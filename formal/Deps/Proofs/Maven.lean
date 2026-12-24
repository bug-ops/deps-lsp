import Deps.Spec.Maven
import Deps.Proofs.Order
import Deps.Proofs.Interval

/-!
# Proofs for `Deps.Spec.Maven`
-/

namespace Deps.Proofs

open Deps.Model Deps.Model.Maven Deps.Spec

section Order

theorem total_key : IsTotalPreorder cmpKey := by
  have S := total_sum (total_then (total_comap total_nat rank) total_str) total_nat
  let f : Key → Str ⊕ Nat := fun
    | .name t => .inl t
    | .num n => .inr n
  have h : cmpKey = fun a b => sumCmp
      (fun x y => (compare (rank x) (rank y)).then (cmpStr x y))
      (fun x y : Nat => compare x y) (f a) (f b) := by
    funext a b
    cases a <;> cases b <;> rfl
  rw [h]
  exact total_comap S f

theorem total_seg : IsTotalPreorder cmpSeg := by
  have S := total_sum (total_pad total_key (.name [])) total_nat
  let f : Seg → List Key ⊕ Nat := fun
    | .qual t => .inl t
    | .num n => .inr n
  have h : cmpSeg = fun a b => sumCmp (padCmp cmpKey (.name []))
      (fun x y : Nat => compare x y) (f a) (f b) := by
    funext a b
    cases a <;> cases b <;> rfl
  rw [h]
  exact total_comap S f

end Order

theorem mavenTotalPreorder : Deps.Spec.mavenTotalPreorder :=
  total_comap (total_pad total_seg release) segments

section Excess

theorem excess_zero {s : Seg} (h : isZeroSeg s = true) : excess s = .eq := by
  simp only [isZeroSeg] at h
  simp [excess, h]

theorem excess_other {s : Seg} (h : isZeroSeg s = false) : excess s = cmpSeg s release := by
  simp only [isZeroSeg] at h
  simp [excess, h]

theorem foldr_excess_right (l : List Seg) :
    l.foldr (fun x acc => (excess x).then acc) .eq =
      padRight cmpSeg release (l.filter fun s => !isZeroSeg s) := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    rw [List.foldr_cons, ih]
    cases h : isZeroSeg x with
    | true => simp [h, excess_zero h, Ordering.then]
    | false => simp [h, excess_other h, padRight]

theorem foldr_excess_left (l : List Seg) :
    l.foldr (fun x acc => (excess x).swap.then acc) .eq =
      padLeft cmpSeg release (l.filter fun s => !isZeroSeg s) := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    rw [List.foldr_cons, ih]
    cases h : isZeroSeg x with
    | true => simp [h, excess_zero h, Ordering.swap, Ordering.then]
    | false => simp [h, excess_other h, padLeft, ← total_seg.swap]

theorem dropExcess_nil_left (b : List Seg) : dropExcessZeros [] b = [] := by
  simp [dropExcessZeros]

theorem dropExcess_nil_right (a : List Seg) :
    dropExcessZeros a [] = a.filter fun s => !isZeroSeg s := by
  simp [dropExcessZeros]

theorem dropExcess_cons (x y : Seg) (a b : List Seg) :
    dropExcessZeros (x :: a) (y :: b) = x :: dropExcessZeros a b := by
  simp [dropExcessZeros]

theorem rangeSegments_eq (a b : List Seg) :
    rangeSegments a b =
      padCmp cmpSeg release (dropExcessZeros a b) (dropExcessZeros b a) := by
  induction a generalizing b with
  | nil =>
    rw [dropExcess_nil_left, dropExcess_nil_right, padCmp_nil_left, rangeSegments,
      foldr_excess_left]
  | cons x xs ih =>
    cases b with
    | nil =>
      rw [dropExcess_nil_left, dropExcess_nil_right, padCmp_nil_right, ← foldr_excess_right]
      rfl
    | cons y ys => rw [dropExcess_cons, dropExcess_cons, rangeSegments, padCmp, ih]

end Excess

theorem mavenRangeDropsExcessZeros : Deps.Spec.mavenRangeDropsExcessZeros :=
  fun a b => rangeSegments_eq (segments a) (segments b)

theorem mavenTryCompareAgreement : Deps.Spec.mavenTryCompareAgreement := by
  intro a b o
  unfold tryCompare
  split
  · rename_i agree
    rw [beq_iff_eq] at agree
    rw [← agree, Option.some.injEq]
    exact ⟨fun h => ⟨h, h⟩, fun h => h.1⟩
  · rename_i differ
    refine ⟨fun h => by simp at h, fun h => ?_⟩
    exact absurd (beq_iff_eq.mpr (h.1.trans h.2.symm)) differ

theorem mavenRangeSymmetric : Deps.Spec.mavenRangeSymmetric := by
  have T := total_pad total_seg release
  refine ⟨fun a => ?_, fun a b => ?_⟩
  · rw [mavenRangeDropsExcessZeros]
    exact T.refl _
  · rw [mavenRangeDropsExcessZeros a b, mavenRangeDropsExcessZeros b a]
    exact T.swap _ _

theorem mavenRangeNotTransitive : Deps.Spec.mavenRangeNotTransitive :=
  ⟨⟨['1'], ['1', '.', '0'], by decide⟩,
    ⟨['1', '.', '0'], ['1'], ['1', '.', 's', 'p'], by decide, by decide, by decide⟩⟩

section Union

/-- Characters that are no brackets, and no commas at depth zero, only accumulate. -/
theorem split_plain {w : Str} (depth : Int) (current rest : Str)
    (h : ∀ x ∈ w, isBracket x = false ∧ (x = ',' → depth ≠ 0)) :
    splitTopLevel depth current (w ++ rest) = splitTopLevel depth (w.reverse ++ current) rest := by
  induction w generalizing current with
  | nil => rfl
  | cons c cs ih =>
    obtain ⟨nb, comma⟩ := h c (List.mem_cons_self ..)
    simp only [isBracket, Bool.or_eq_false_iff] at nb
    obtain ⟨⟨⟨n1, n2⟩, n3⟩, n4⟩ := nb
    have sep : (c == ',' && depth == 0) = false := by
      cases e : c == ',' with
      | false => rfl
      | true =>
        rw [beq_iff_eq] at e
        simpa using comma e
    rw [List.cons_append, splitTopLevel]
    simp only [n1, n2, n3, n4, sep, Bool.or_self, Bool.false_eq_true, ite_false]
    rw [ih (c :: current) fun x hx => h x (List.mem_cons_of_mem _ hx)]
    simp

theorem split_group {o c : Char} {inner : Str} (ho : isOpener o) (hc : isCloser c)
    (free : ∀ x ∈ inner, isBracket x = false) (current rest : Str) :
    splitTopLevel 0 current (o :: (inner ++ [c]) ++ rest) =
      splitTopLevel 0 ((o :: (inner ++ [c])).reverse ++ current) rest := by
  have opens : (o == '[' || o == '(') = true := by rcases ho with rfl | rfl <;> decide
  have closes : (c == '[' || c == '(') = false ∧ (c == ']' || c == ')') = true := by
    rcases hc with rfl | rfl <;> decide
  have shape : o :: (inner ++ [c]) ++ rest = o :: (inner ++ (c :: rest)) := by simp
  rw [shape, splitTopLevel]
  simp only [opens, ite_true]
  rw [split_plain (0 + 1) (o :: current) (c :: rest)
    fun x hx => ⟨free x hx, fun _ => by decide⟩, splitTopLevel]
  simp only [closes.1, closes.2, Bool.false_eq_true, ite_false, ite_true]
  simp

theorem space_plain {c : Char} (h : isSpace c = true) :
    isBracket c = false ∧ (c = ',' → (0 : Int) ≠ 0) := by
  have not : ∀ x : Char, isSpace x = false → (c == x) = false := fun x hx =>
    beq_false_of_ne fun e => by
      rw [e, hx] at h
      exact Bool.false_ne_true h
  refine ⟨?_, fun e => ?_⟩
  · simp [isBracket, not '[' (by decide), not ']' (by decide), not '(' (by decide),
      not ')' (by decide)]
  · have := not ',' (by decide)
    simp [e] at this

theorem parse_padded (cmp : Str → Str → Ordering) {o c : Char} {inner before after : Str}
    (ho : isOpener o) (hc : isCloser c) (hb : ∀ x ∈ before, isSpace x = true)
    (ha : ∀ x ∈ after, isSpace x = true) :
    parseInterval cmp (before ++ o :: (inner ++ [c]) ++ after) =
      parseInterval cmp (o :: (inner ++ [c])) := by
  have trimmed : trim (before ++ o :: (inner ++ [c]) ++ after) =
      trim (o :: (inner ++ [c])) := by
    rw [trim_group ho hc]
    have := trim_around (body := inner) hb ha (opener_not_space ho) (closer_not_space hc)
    simpa using this
  unfold parseInterval
  rw [trimmed]

theorem spaces_split (s : Str) :
    ∃ w, s = w ++ trimStart s ∧ ∀ x ∈ w, isSpace x = true :=
  ⟨s.takeWhile isSpace, List.takeWhile_append_dropWhile.symm, fun _ => mem_takeWhile⟩

/-- What `count_intervals` accepts splits into intervals that all parse, and ends in a closing
bracket. -/
theorem counted_parses (cmp : Str → Str → Ordering) {accepts : Str → Bool}
    (nonempty : accepts [] = false) {fuel n : Nat} {s before : Str}
    (h : countFrom accepts fuel s = some n) (hb : ∀ x ∈ before, isSpace x = true) :
    (∀ piece ∈ splitTopLevel 0 before.reverse s, (parseInterval cmp piece).isSome = true) ∧
      ∃ front c after, s = front ++ c :: after ∧ isCloser c ∧ ∀ x ∈ after, isSpace x = true := by
  induction fuel generalizing s before n with
  | zero => simp [countFrom] at h
  | succ fuel ih =>
    simp only [countFrom] at h
    split at h
    · simp at h
    rename_i tail taken
    obtain ⟨o, c, inner, shape, G⟩ := takeGroup_spec cmp nonempty taken
    obtain ⟨gap, tailShape, hgap⟩ := spaces_split tail
    have read : splitTopLevel 0 before.reverse s =
        splitTopLevel 0 (gap.reverse ++ ((o :: (inner ++ [c])).reverse ++ before.reverse))
          (trimStart tail) := by
      rw [shape, split_group G.opener G.closer G.free]
      conv => lhs; rw [tailShape]
      exact split_plain 0 _ _ fun x hx => space_plain (hgap x hx)
    have first : (parseInterval cmp (before ++ o :: (inner ++ [c]) ++ gap)).isSome = true := by
      rw [parse_padded cmp G.opener G.closer hb hgap]
      exact Option.isSome_iff_exists.mpr G.parses
    have piece : (gap.reverse ++ ((o :: (inner ++ [c])).reverse ++ before.reverse)).reverse =
        before ++ o :: (inner ++ [c]) ++ gap := by
      simp
    split at h
    · rename_i done
      rw [read, done]
      refine ⟨fun p hp => ?_, o :: inner, c, tail, by simp [shape], G.closer, ?_⟩
      · rw [splitTopLevel, List.mem_singleton, piece] at hp
        rw [hp]
        exact first
      · rw [done, List.append_nil] at tailShape
        rw [tailShape]
        exact hgap
    · rename_i rest comma
      obtain ⟨m, more, _⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨lead, restShape, hlead⟩ := spaces_split rest
      obtain ⟨parses, front, last, after, e, closer, spaces⟩ := ih more hlead
      have next : splitTopLevel 0 [] rest = splitTopLevel 0 lead.reverse (trimStart rest) := by
        conv => lhs; rw [restShape]
        rw [split_plain 0 _ _ fun x hx => space_plain (hlead x hx), List.append_nil]
      refine ⟨fun p hp => ?_, o :: (inner ++ [c]) ++ gap ++ ',' :: lead ++ front, last, after,
        ?_, closer, spaces⟩
      · have cut : ∀ current : Str, splitTopLevel 0 current (',' :: rest) =
            current.reverse :: splitTopLevel 0 [] rest := fun _ => rfl
        rw [read, comma, cut, piece, next] at hp
        rcases List.mem_cons.mp hp with rfl | hp
        · exact first
        · exact parses p hp
      · have whole : tail = gap ++ ',' :: (lead ++ (front ++ last :: after)) := by
          rw [← e, ← restShape, ← comma]
          exact tailShape
        rw [shape, whole]
        simp
    · simp at h

theorem lastPiece_getLast {p : Char → Bool} {s last : Str} {init : List Str}
    (h : splitOnP p s = init ++ [last]) (ne : last ≠ []) : s.getLast? = last.getLast? := by
  induction s generalizing init last with
  | nil =>
    cases init with
    | nil =>
      simp [splitOnP] at h
      exact absurd h.symm (by simpa using ne)
    | cons f r => simp [splitOnP] at h
  | cons c cs ih =>
    have tailNe : ∀ {init' : List Str} {last' : Str}, splitOnP p cs = init' ++ [last'] →
        last' ≠ [] → (c :: cs).getLast? = last'.getLast? := by
      intro init' last' e ne'
      have same := ih e ne'
      have : cs ≠ [] := by
        rintro rfl
        rw [List.getLast?_eq_some_getLast ne'] at same
        cases same
      rw [List.getLast?_cons, same, List.getLast?_eq_some_getLast ne']
      rfl
    by_cases hc : p c = true
    · rw [splitOnP_cons_sep hc] at h
      cases init with
      | nil =>
        injection h with e _
        exact absurd e.symm ne
      | cons f r =>
        injection h with _ h
        exact tailNe h ne
    · cases split : splitOnP p cs with
      | nil => exact absurd split (splitOnP_ne_nil p cs)
      | cons first rest =>
        rw [splitOnP_cons_other (by simpa using hc) split] at h
        cases init with
        | nil =>
          injection h with e₁ e₂
          subst e₁ e₂
          cases first with
          | nil =>
            have empty : cs = [] := by
              cases cs with
              | nil => rfl
              | cons d ds =>
                by_cases hd : p d = true
                · rw [splitOnP_cons_sep hd] at split
                  injection split with _ e
                  exact absurd e (splitOnP_ne_nil p ds)
                · cases s₁ : splitOnP p ds with
                  | nil => exact absurd s₁ (splitOnP_ne_nil p ds)
                  | cons f r =>
                    rw [splitOnP_cons_other (by simpa using hd) s₁] at split
                    cases split
            subst empty
            rfl
          | cons d t =>
            have := tailNe (init' := []) split (by simp)
            rw [this]
            simp [List.getLast?_cons]
        | cons f r =>
          injection h with _ h
          exact tailNe (init' := first :: r) (by rw [split, h]; rfl) ne

end Union

section Denotation

theorem range_head {r : Str} (h : isRange r = true) :
    ∃ c cs, trimStart r = c :: cs ∧ isOpener c := by
  unfold isRange at h
  split at h
  · rename_i c cs e
    exact ⟨c, cs, e, by simpa [isOpener] using h⟩
  · exact absurd h Bool.false_ne_true

theorem counted_is_range {r : Str} {n : Nat}
    (h : countIntervals isNamedVersion (trim r) = some n) : isRange r = true := by
  simp only [countIntervals, trim_trim, countFrom] at h
  split at h
  · simp at h
  rename_i tail taken
  obtain ⟨o, c, inner, shape, G⟩ := takeGroup_spec compareForRange (by decide) taken
  cases start : trimStart r with
  | nil =>
    have : trim r = [] := by rw [trim, start]; rfl
    rw [this] at shape
    cases shape
  | cons d ds =>
    obtain ⟨rest, e⟩ := trim_cons start
    rw [e] at shape
    injection shape with same _
    unfold isRange
    rw [start, same]
    rcases G.opener with rfl | rfl <;> rfl

theorem named_not_range {r : Str} (h : isNamedVersion (trim r) = true) : isRange r = false := by
  cases hr : isRange r with
  | false => rfl
  | true =>
    obtain ⟨c, cs, start, opener⟩ := range_head hr
    obtain ⟨rest, e⟩ := trim_cons start
    simp only [isNamedVersion, isVersionToken, e, Bool.and_eq_true, List.all_cons] at h
    obtain ⟨⟨_, ⟨_, token, _⟩⟩, _⟩ := h
    rcases opener with rfl | rfl <;> exact absurd token (by decide)

/-- A recognised range: every member parses, and it ends where no snapshot pin can. -/
theorem range_recognised {r : Str} (accepted : recognised r = true) (range : isRange r = true) :
    (∃ ranges, parseRange r = some ranges) ∧ ∃ c, (trim r).getLast? = some c ∧ isCloser c := by
  simp only [recognised, Bool.or_eq_true] at accepted
  rcases accepted with named | counted
  · rw [named_not_range named] at range
    exact absurd range Bool.false_ne_true
  obtain ⟨n, count⟩ := Option.isSome_iff_exists.mp counted
  simp only [countIntervals, trim_trim] at count
  obtain ⟨parses, front, c, after, shape, closer, spaces⟩ :=
    counted_parses compareForRange (by decide) (before := []) count (by simp)
  refine ⟨mapM_isSome parses, c, ?_, closer⟩
  have empty : after = [] := by
    cases last : after.getLast? with
    | none => exact List.getLast?_eq_none_iff.mp last
    | some x =>
      have solid : isSpace x = false := by
        refine trim_last (s := r) ?_
        rw [shape, List.getLast?_append, List.getLast?_cons, last]
        rfl
      rw [spaces x (List.mem_of_getLast? last)] at solid
      exact absurd solid.symm Bool.false_ne_true
  rw [shape, empty]
  simp

theorem snapshot_last {r : Str} (h : isSnapshot r = true ∨ isTimestampedSnapshot r = true) :
    ∃ x, r.getLast? = some x ∧ isSpace x = false ∧ ¬isCloser x := by
  rcases h with pin | stamped
  · rw [isSnapshot, List.isSuffixOf_iff_suffix] at pin
    obtain ⟨front, e⟩ := pin
    refine ⟨'T', ?_, by decide, by simp [isCloser]⟩
    rw [← e, List.getLast?_append]
    rfl
  · unfold isTimestampedSnapshot at stamped
    split at stamped
    case h_2 => exact absurd stamped Bool.false_ne_true
    rename_i build stamp base more pieces
    rw [Bool.and_eq_true] at stamped
    obtain ⟨nonempty, digits⟩ := numeric_mem stamped.1
    have split : splitOnP (· == '-') r = (stamp :: base :: more).reverse ++ [build] := by
      rw [← List.reverse_cons, ← pieces, List.reverse_reverse]
    have digit := digits _ (List.getLast_mem nonempty)
    refine ⟨build.getLast nonempty, ?_, digit_not_space digit, ?_⟩
    · rw [lastPiece_getLast split nonempty, List.getLast?_eq_some_getLast nonempty]
    · rintro (e | e) <;> rw [e] at digit <;> exact absurd digit (by decide)

end Denotation

theorem mavenRangeDenotation : Deps.Spec.mavenRangeDenotation := by
  intro r accepted range
  obtain ⟨⟨ranges, parsed⟩, c, last, closer⟩ := range_recognised accepted.1 range
  refine ⟨ranges, parsed, fun v => ?_⟩
  intro denoted
  have member : rangeSatisfies v r = true ↔ denoted := by
    simp [denoted, rangeSatisfies, parsed, List.any_eq_true, rangeContains_iff]
  have notPin : ¬(isSnapshot r = true ∨ isTimestampedSnapshot r = true) := by
    intro pin
    obtain ⟨x, end_, solid, open_⟩ := snapshot_last pin
    rw [trim_getLast end_ solid] at last
    cases last
    exact open_ closer
  have notChannel : (r == ['L', 'A', 'T', 'E', 'S', 'T']) = false ∧
      (r == ['R', 'E', 'L', 'E', 'A', 'S', 'E']) = false := by
    refine ⟨beq_false_of_ne ?_, beq_false_of_ne ?_⟩ <;>
    · rintro rfl
      exact absurd range (by decide)
  have compiled : compiledMatches v r = some (rangeSatisfies v r) := by
    have s : isSnapshot r = false := by simpa using fun h => notPin (.inl h)
    have t : isTimestampedSnapshot r = false := by simpa using fun h => notPin (.inr h)
    simp [compiledMatches, range, parsed, notChannel.1, notChannel.2, s, t]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simpa [satisfies, range] using member
  · simpa [compiled] using member
  · simp [compiled]
  · simpa [alreadyResolvesTo, compiled] using member
  · simpa [upToDate, satisfies, range] using member

theorem mavenBareDenotation : Deps.Spec.mavenBareDenotation := by
  intro r accepted bare v snapshot denoted
  have named : isNamedVersion (trim r) = true := by
    have h := accepted.1
    simp only [recognised, Bool.or_eq_true] at h
    rcases h with named | counted
    · exact named
    · obtain ⟨n, count⟩ := Option.isSome_iff_exists.mp counted
      rw [counted_is_range count] at bare
      exact absurd bare.symm Bool.false_ne_true
  have notChannel : (r == ['L', 'A', 'T', 'E', 'S', 'T']) = false ∧
      (r == ['R', 'E', 'L', 'E', 'A', 'S', 'E']) = false := by
    refine ⟨beq_false_of_ne ?_, beq_false_of_ne ?_⟩ <;>
    · rintro rfl
      exact absurd named (by decide)
  have compiled : compiledMatches v r = some true ↔ denoted := by
    simp only [compiledMatches, bare, notChannel.1, notChannel.2, Bool.false_and, Bool.false_or,
      Bool.false_eq_true, ite_false, denoted, snapshot]
    split
    · rename_i pin
      rw [Bool.or_eq_true] at pin
      exact ⟨fun _ => .inl pin, fun _ => rfl⟩
    · rename_i none_
      rw [Bool.or_eq_true] at none_
      simp [none_]
  have some_ : (compiledMatches v r).isSome = true := by
    simp only [compiledMatches, bare, Bool.false_and, Bool.false_eq_true, ite_false]
    split <;> rfl
  have literal : satisfies v r = true ↔ v = r := by
    simp [satisfies, bare]
  refine ⟨literal, compiled, some_, ?_, ?_⟩
  · simpa [alreadyResolvesTo] using compiled
  · exact literal

section Documented

/-- A requirement that is one group is evaluated as that interval. -/
theorem maven_group {o c : Char} {inner : Str} {range : Range} (ho : isOpener o)
    (hc : isCloser c) (free : ∀ x ∈ inner, isBracket x = false)
    (parsed : parseInterval compareForRange (o :: (inner ++ [c])) = some range) (v : Str) :
    satisfies v (o :: (inner ++ [c])) = true ↔ InRange compareForRange v range := by
  have isR : isRange (o :: (inner ++ [c])) = true := by
    rcases ho with rfl | rfl <;> simp [isRange, trimStart, isSpace]
  have one : splitTopLevel 0 [] (o :: (inner ++ [c])) = [o :: (inner ++ [c])] := by
    have := split_group ho hc free [] []
    rw [List.append_nil, List.append_nil] at this
    rw [this, splitTopLevel, List.reverse_reverse]
  have ranges : parseRange (o :: (inner ++ [c])) = some [range] := by
    simp [parseRange, trim_group ho hc, one, List.mapM_cons, parsed]
  simp [satisfies, isR, rangeSatisfies, ranges, rangeContains_iff]

/-- Two groups separated by a comma are their union. -/
theorem maven_union {o₁ c₁ o₂ c₂ : Char} {inner₁ inner₂ : Str} {first second : Range}
    (ho₁ : isOpener o₁) (hc₁ : isCloser c₁) (ho₂ : isOpener o₂) (hc₂ : isCloser c₂)
    (free₁ : ∀ x ∈ inner₁, isBracket x = false) (free₂ : ∀ x ∈ inner₂, isBracket x = false)
    (parsed₁ : parseInterval compareForRange (o₁ :: (inner₁ ++ [c₁])) = some first)
    (parsed₂ : parseInterval compareForRange (o₂ :: (inner₂ ++ [c₂])) = some second) (v : Str) :
    satisfies v (o₁ :: (inner₁ ++ [c₁]) ++ ',' :: o₂ :: (inner₂ ++ [c₂])) = true ↔
      InRange compareForRange v first ∨ InRange compareForRange v second := by
  have isR : isRange (o₁ :: (inner₁ ++ [c₁]) ++ ',' :: o₂ :: (inner₂ ++ [c₂])) = true := by
    rcases ho₁ with rfl | rfl <;> simp [isRange, trimStart, isSpace]
  have trimmed : trim (o₁ :: (inner₁ ++ [c₁]) ++ ',' :: o₂ :: (inner₂ ++ [c₂])) =
      o₁ :: (inner₁ ++ [c₁]) ++ ',' :: o₂ :: (inner₂ ++ [c₂]) := by
    refine trim_eq_self (fun x hx => ?_) (fun x hx => ?_)
    · cases hx
      exact opener_not_space ho₁
    · have shape : o₁ :: (inner₁ ++ [c₁]) ++ ',' :: o₂ :: (inner₂ ++ [c₂]) =
          (o₁ :: (inner₁ ++ [c₁]) ++ ',' :: o₂ :: inner₂) ++ [c₂] := by simp
      rw [shape, List.getLast?_append] at hx
      cases hx
      exact closer_not_space hc₂
  have two : splitTopLevel 0 [] (o₁ :: (inner₁ ++ [c₁]) ++ ',' :: o₂ :: (inner₂ ++ [c₂])) =
      [o₁ :: (inner₁ ++ [c₁]), o₂ :: (inner₂ ++ [c₂])] := by
    have cut : ∀ current rest : Str, splitTopLevel 0 current (',' :: rest) =
        current.reverse :: splitTopLevel 0 [] rest := fun _ _ => rfl
    have last := split_group ho₂ hc₂ free₂ [] []
    rw [List.append_nil, List.append_nil] at last
    rw [split_group ho₁ hc₁ free₁, List.append_nil, cut, List.reverse_reverse, last,
      splitTopLevel, List.reverse_reverse]
  have ranges : parseRange (o₁ :: (inner₁ ++ [c₁]) ++ ',' :: o₂ :: (inner₂ ++ [c₂])) =
      some [first, second] := by
    simp only [parseRange, trimmed, two, List.mapM_cons, List.mapM_nil, parsed₁, parsed₂]
    rfl
  simp only [satisfies, isR, ite_true, rangeSatisfies, ranges, List.any_cons, List.any_nil,
    Bool.or_false, Bool.or_eq_true, rangeContains_iff]

end Documented

theorem mavenDocumentedRanges : Deps.Spec.mavenDocumentedRanges := by
  intro v a b ha hb
  refine ⟨fun _ => ?_, fun i _ => ?_, fun i _ => ?_, fun lt i j _ => ?_, fun i j _ => ?_⟩
  · exact maven_group (.inl rfl) (.inl rfl) (plain_no_bracket ha) (parseInterval_pin _ ha) v
  · have parsed := parseInterval_minimum compareForRange ha i
    rw [minimumText_shape] at parsed ⊢
    have free : ∀ x ∈ a ++ [','], isBracket x = false := fun x hx =>
      (List.mem_append.mp hx).elim (plain_no_bracket ha x) free_comma
    rw [maven_group (opener_of i) (.inr rfl) free parsed]
    cases i <;> simp [InRange, AboveEdge, BelowEdge, NotBelow]
  · have parsed := parseInterval_maximum compareForRange hb i
    rw [maximumText_shape] at parsed ⊢
    rw [maven_group (.inr rfl) (closer_of i) (maximum_free hb) parsed]
    cases i <;> simp [InRange, AboveEdge, BelowEdge, NotAbove]
  · have parsed := parseInterval_between compareForRange ha hb lt i j
    rw [betweenText_shape] at parsed ⊢
    rw [maven_group (opener_of i) (closer_of j) (between_free ha hb) parsed]
    cases i <;> cases j <;> simp [InRange, AboveEdge, BelowEdge, NotBelow, NotAbove]
  · have upper := parseInterval_maximum compareForRange ha i
    have lower := parseInterval_minimum compareForRange hb j
    rw [maximumText_shape] at upper ⊢
    rw [minimumText_shape] at lower ⊢
    have free : ∀ x ∈ b ++ [','], isBracket x = false := fun x hx =>
      (List.mem_append.mp hx).elim (plain_no_bracket hb x) free_comma
    rw [maven_union (.inr rfl) (closer_of i) (opener_of j) (.inr rfl) (maximum_free ha) free
      upper lower]
    cases i <;> cases j <;> simp [InRange, AboveEdge, BelowEdge, NotBelow, NotAbove]

end Deps.Proofs
