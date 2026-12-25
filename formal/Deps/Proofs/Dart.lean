import Deps.Spec.Dart
import Deps.Proofs.Order
import Deps.Proofs.Interval
import Deps.Proofs.Heuristic

/-!
# Proofs for `Deps.Spec.Dart`
-/

namespace Deps.Proofs

open Deps.Model Deps.Model.Dart Deps.Spec

section Order

theorem total_dartIdentifier : IsTotalPreorder cmpIdentifier := by
  have S := total_sum total_nat total_str
  let f : Identifier → Nat ⊕ Str := fun
    | .numeric n => .inl n
    | .alphaNumeric t => .inr t
  have h : cmpIdentifier = fun a b => sumCmp (fun x y => compare x y) cmpStr (f a) (f b) := by
    funext a b
    cases a <;> cases b <;> rfl
  rw [h]
  exact total_comap S f

theorem total_unit : IsTotalPreorder fun _ _ : Unit => Ordering.eq :=
  ⟨fun _ => rfl, fun _ _ => rfl, fun _ _ _ _ _ => by simp⟩

theorem total_dartPre : IsTotalPreorder cmpPre := by
  have S := total_sum (total_lex total_dartIdentifier) total_unit
  let f : Option (List Identifier) → List Identifier ⊕ Unit := fun
    | some ids => .inl ids
    | none => .inr ()
  have h : cmpPre =
      fun a b => sumCmp (lexCmp cmpIdentifier) (fun _ _ => Ordering.eq) (f a) (f b) := by
    funext a b
    cases a <;> cases b <;> rfl
  rw [h]
  exact total_comap S f

theorem total_dartBuild : IsTotalPreorder cmpBuild := by
  have S := total_sum total_unit (total_lex total_dartIdentifier)
  let f : Option (List Identifier) → Unit ⊕ List Identifier := fun
    | some ids => .inr ids
    | none => .inl ()
  have h : cmpBuild =
      fun a b => sumCmp (fun _ _ => Ordering.eq) (lexCmp cmpIdentifier) (f a) (f b) := by
    funext a b
    cases a <;> cases b <;> rfl
  rw [h]
  exact total_comap S f

theorem total_dart : IsTotalPreorder compareVersions :=
  total_comap
    (total_then (total_comap (total_pad total_nat 0) Version.core)
      (total_then (total_comap total_dartPre Version.pre)
        (total_comap total_dartBuild Version.build)))
    parse

end Order

theorem dartTotalPreorder : Deps.Spec.dartTotalPreorder :=
  total_dart

section Tokens

/-- A character no whitespace splits. -/
def Solid (s : Str) : Prop :=
  ∀ c ∈ s, isSpace c = false

/-- The end of a text or the start of whitespace. -/
def AtBreak (s : Str) : Prop :=
  ∀ c, s.head? = some c → isSpace c = true

/-- Whether whitespace after this token is dropped. -/
def endsOperator (token : Str) : Bool :=
  token.getLast?.any fun c => c == '<' || c == '>' || c == '=' || c == '^'

theorem splitWhitespace_nil : splitWhitespace [] = [] := rfl

theorem splitWhitespace_space {c : Char} (h : isSpace c = true) (cs : Str) :
    splitWhitespace (c :: cs) = splitWhitespace cs := by
  simp [splitWhitespace, splitOnP_cons_sep h]

theorem splitWhitespace_token {token rest : Str} (ne : token ≠ []) (solid : Solid token)
    (brk : AtBreak rest) :
    splitWhitespace (token ++ rest) = token :: splitWhitespace rest := by
  cases rest with
  | nil => simp [splitWhitespace, splitOnP_none solid, ne, splitOnP]
  | cons c cs =>
    have hc : isSpace c = true := brk c rfl
    rw [splitWhitespace_space hc]
    simp [splitWhitespace, splitOnP_first solid hc, ne]

theorem solid_takeWhile (s : Str) : Solid (s.takeWhile fun c => !isSpace c) := by
  induction s with
  | nil => simp [Solid]
  | cons c cs ih =>
    intro x hx
    rw [List.takeWhile_cons] at hx
    split at hx
    · rename_i hc
      rcases List.mem_cons.mp hx with rfl | hx
      · simpa using hc
      · exact ih x hx
    · simp at hx

theorem atBreak_dropWhile (s : Str) : AtBreak (s.dropWhile fun c => !isSpace c) := by
  intro c hc
  have h := List.head?_dropWhile_not (fun c => !isSpace c) s
  rw [hc] at h
  simpa using h

/-- A text that does not start with whitespace is its first token and the rest. -/
theorem first_token {c : Char} (hc : isSpace c = false) (cs : Str) :
    ∃ token rest, c :: cs = token ++ rest ∧ token ≠ [] ∧ Solid token ∧ AtBreak rest := by
  refine ⟨(c :: cs).takeWhile fun c => !isSpace c, (c :: cs).dropWhile fun c => !isSpace c,
    List.takeWhile_append_dropWhile.symm, ?_, solid_takeWhile _, atBreak_dropWhile _⟩
  simp [hc]

theorem endsOperator_cons (c d : Char) (ds : Str) :
    endsOperator (c :: d :: ds) = endsOperator (d :: ds) := by
  simp [endsOperator, List.getLast?_cons_cons]

theorem drop_token {token : Str} (ne : token ≠ []) (solid : Solid token) (flag : Bool)
    (rest : Str) :
    dropSpaceAfterOperator flag (token ++ rest) =
      token ++ dropSpaceAfterOperator (endsOperator token) rest := by
  induction token generalizing flag with
  | nil => exact absurd rfl ne
  | cons c cs ih =>
    have hc : isSpace c = false := solid c (List.mem_cons_self ..)
    simp only [List.cons_append, dropSpaceAfterOperator, hc, Bool.and_false,
      Bool.false_eq_true, ↓reduceIte]
    cases cs with
    | nil => simp [endsOperator]
    | cons d ds =>
      rw [ih (by simp) fun x hx => solid x (List.mem_cons_of_mem _ hx), endsOperator_cons]

/-- Text without whitespace is left as it is. -/
theorem drop_solid {s : Str} (solid : Solid s) (flag : Bool) :
    dropSpaceAfterOperator flag s = s := by
  cases s with
  | nil => rfl
  | cons c cs =>
    have h := drop_token (token := c :: cs) (by simp) solid flag []
    simpa [dropSpaceAfterOperator] using h

theorem drop_after_operator (s : Str) :
    dropSpaceAfterOperator true s = dropSpaceAfterOperator false (s.dropWhile isSpace) := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    cases hc : isSpace c with
    | true => simp [dropSpaceAfterOperator, hc, ih]
    | false => simp [dropSpaceAfterOperator, hc]

theorem splitWhitespace_dropWhile (s : Str) :
    splitWhitespace (s.dropWhile isSpace) = splitWhitespace s := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    cases hc : isSpace c with
    | true => simp [hc, ih, splitWhitespace_space hc]
    | false => simp [hc]

/-- The tokens of the normalized text: a token that ends in an operator takes the next one. -/
def mergeTokens : List Str → List Str
  | [] => []
  | token :: rest =>
    if endsOperator token then
      match mergeTokens rest with
      | [] => [token]
      | next :: tail => (token ++ next) :: tail
    else token :: mergeTokens rest

theorem split_drop (s : Str) (flag : Bool) :
    splitWhitespace (dropSpaceAfterOperator flag s) = mergeTokens (splitWhitespace s) := by
  induction h : s.length using Nat.strongRecOn generalizing s flag with
  | ind n ih =>
    subst h
    cases s with
    | nil => rfl
    | cons c cs =>
      cases hc : isSpace c with
      | true =>
        rw [splitWhitespace_space hc]
        cases flag with
        | true =>
          simp only [dropSpaceAfterOperator, hc, Bool.and_self, ↓reduceIte]
          exact ih _ (by simp) cs true rfl
        | false =>
          have hop : (c == '<' || c == '>' || c == '=' || c == '^') = false := by
            apply Bool.eq_false_iff.mpr
            intro h
            simp only [Bool.or_eq_true, beq_iff_eq] at h
            rcases h with ((rfl | rfl) | rfl) | rfl <;> exact absurd hc (by decide)
          simp only [dropSpaceAfterOperator, Bool.false_and, Bool.false_eq_true, ↓reduceIte, hop]
          rw [splitWhitespace_space hc]
          exact ih _ (by simp) cs false rfl
      | false =>
        obtain ⟨token, rest, eq, ne, solid, brk⟩ := first_token hc cs
        have shorter : rest.length < (c :: cs).length := by
          have := List.length_pos_iff.mpr ne
          rw [eq, List.length_append]
          omega
        rw [eq, drop_token ne solid, splitWhitespace_token ne solid brk, mergeTokens]
        cases he : endsOperator token with
        | false =>
          have brk' : AtBreak (dropSpaceAfterOperator false rest) := by
            intro x hx
            cases rest with
            | nil => simp [dropSpaceAfterOperator] at hx
            | cons d ds =>
              have hd : isSpace d = true := brk d rfl
              simp [dropSpaceAfterOperator] at hx
              exact hx ▸ hd
          rw [splitWhitespace_token ne solid brk', ih _ shorter rest false rfl]
          simp
        | true =>
          simp only [↓reduceIte]
          rw [drop_after_operator, ← splitWhitespace_dropWhile rest]
          have le : (rest.dropWhile isSpace).length ≤ rest.length :=
            (List.dropWhile_sublist _).length_le
          cases hr : rest.dropWhile isSpace with
          | nil =>
            have h := splitWhitespace_token (rest := []) ne solid (by simp [AtBreak])
            simpa [dropSpaceAfterOperator, splitWhitespace_nil, mergeTokens] using h
          | cons d ds =>
            have hd : isSpace d = false := by
              have h := List.head?_dropWhile_not isSpace rest
              rw [hr] at h
              simpa using h
            have lt : (d :: ds).length < (c :: cs).length := by
              rw [← hr]; omega
            have step := ih _ lt (d :: ds) false rfl
            have head : ∃ tail, dropSpaceAfterOperator false (d :: ds) = d :: tail := by
              simp [dropSpaceAfterOperator]
            obtain ⟨tail, ht⟩ := head
            obtain ⟨next, after, eq', ne', solid', brk'⟩ := first_token hd tail
            rw [ht, eq', splitWhitespace_token ne' solid' brk'] at step
            rw [ht, eq', ← step, ← List.append_assoc]
            exact splitWhitespace_token (by simp [ne]) (fun x hx =>
              (List.mem_append.mp hx).elim (solid x) (solid' x)) brk'

/-- Dropping the spaces after operators and separating clauses commute. -/
theorem separate_drop (s : Str) (flag : Bool) (p q : Char)
    (flagged : flag = (q == '<' || q == '>' || q == '=' || q == '^'))
    (related : p = q ∨ (flag = true ∧ isSpace p = true)) :
    separateFrom q (dropSpaceAfterOperator flag s) =
      dropSpaceAfterOperator flag (separateFrom p s) := by
  induction s generalizing flag p q with
  | nil => rfl
  | cons c cs ih =>
    by_cases skip : (flag && isSpace c) = true
    · have both : flag = true ∧ isSpace c = true := by simpa using skip
      have no : startsClause p c = false := by
        have h : (c == '<' || c == '>' || c == '^') = false := by
          apply Bool.eq_false_iff.mpr
          intro h
          simp only [Bool.or_eq_true, beq_iff_eq] at h
          rcases h with (rfl | rfl) | rfl <;> exact absurd both.2 (by decide)
        simp [startsClause, h]
      simp only [separateFrom, no, Bool.false_eq_true, ↓reduceIte, dropSpaceAfterOperator, skip]
      have := ih true c q (both.1 ▸ flagged) (.inr ⟨rfl, both.2⟩)
      simpa only [both.1] using this
    · have same : startsClause p c = startsClause q c := by
        rcases related with rfl | ⟨on, space⟩
        · rfl
        · have op : (q == '<' || q == '>' || q == '=' || q == '^') = true := flagged ▸ on
          simp [startsClause, space, op]
      have next := ih (c == '<' || c == '>' || c == '=' || c == '^') c c rfl (.inl rfl)
      cases start : startsClause q c with
      | false =>
        simp only [dropSpaceAfterOperator, skip, Bool.false_eq_true, ↓reduceIte, separateFrom,
          same, start, next]
      | true =>
        have off : flag = false := by
          rw [flagged]
          simp only [startsClause, Bool.and_eq_true, Bool.not_eq_true'] at start
          exact start.2
        have space : isSpace ' ' = true := by decide
        have plain : (' ' == '<' || ' ' == '>' || ' ' == '=' || ' ' == '^') = false := by decide
        simp only [dropSpaceAfterOperator, Bool.false_eq_true, ↓reduceIte, separateFrom,
          same, start, off, Bool.false_and, plain, next]

theorem split_normalize (r : Str) :
    splitWhitespace (normalize r) = mergeTokens (splitWhitespace (separateClauses (trim r))) := by
  rw [normalize, separateClauses, separate_drop (trim r) false ' ' ' ' (by decide) (.inl rfl),
    split_drop]
  rfl

theorem separate_getLast (s : Str) (p : Char) : (separateFrom p s).getLast? = s.getLast? := by
  induction s generalizing p with
  | nil => rfl
  | cons c cs ih =>
    have tail : (c :: separateFrom c cs).getLast? = (c :: cs).getLast? := by
      rw [List.getLast?_cons, List.getLast?_cons, ih]
    unfold separateFrom
    split
    · rw [List.getLast?_cons_cons, tail]
    · exact tail

theorem separate_append (x y : Str) (p : Char) :
    separateFrom p (x ++ y) = separateFrom p x ++ separateFrom (x.getLast?.getD p) y := by
  induction x generalizing p with
  | nil => rfl
  | cons c cs ih =>
    have last : (c :: cs).getLast?.getD p = cs.getLast?.getD c := by
      rw [List.getLast?_cons, Option.getD_some]
    rw [last]
    simp only [List.cons_append, separateFrom, ih]
    split <;> simp

/-- A text without `<`, `>` or `^` is one clause. -/
theorem separate_plain {s : Str} (h : ∀ c ∈ s, (c == '<' || c == '>' || c == '^') = false)
    (p : Char) : separateFrom p s = s := by
  induction s generalizing p with
  | nil => rfl
  | cons c cs ih =>
    have no : startsClause p c = false := by simp [startsClause, h c (List.mem_cons_self ..)]
    simp only [separateFrom, no, Bool.false_eq_true, ↓reduceIte,
      ih (fun x hx => h x (List.mem_cons_of_mem _ hx))]

end Tokens

section Clauses

/-- A character of a version operand. -/
def operandChar (c : Char) : Bool :=
  c.isAlphanum || c == '.' || c == '-' || c == '_' || c == '+'

theorem operandChar_plain {c : Char} (h : operandChar c = true) :
    isSpace c = false ∧ isOperatorChar c = false := by
  simp only [operandChar, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with (((h | rfl) | rfl) | rfl) | rfl
  · refine ⟨alnum_not_space h, ?_⟩
    apply Bool.eq_false_iff.mpr
    intro hop
    simp only [isOperatorChar, Bool.or_eq_true, beq_iff_eq] at hop
    rcases hop with ((((rfl | rfl) | rfl) | rfl) | rfl) | rfl <;> exact absurd h (by decide)
  all_goals decide

/-- A text that starts with a digit. -/
def StartsDigit (s : Str) : Prop :=
  ∃ d tail, s = d :: tail ∧ d.isDigit = true

/-- A clause whose operator is followed by its operand. -/
def Shaped : Str → Prop
  | '^' :: rest => StartsDigit rest
  | '>' :: '=' :: rest => StartsDigit rest
  | '>' :: rest => StartsDigit rest
  | '<' :: '=' :: rest => StartsDigit rest
  | '<' :: rest => StartsDigit rest
  | clause => StartsDigit clause

theorem startsDigit_append {s : Str} (h : StartsDigit s) (u : Str) : StartsDigit (s ++ u) := by
  obtain ⟨d, tail, rfl, hd⟩ := h
  exact ⟨d, tail ++ u, rfl, hd⟩

theorem shaped_of_digit {c : Str} (h : StartsDigit c) : Shaped c := by
  obtain ⟨d, tail, rfl, hd⟩ := h
  have h1 : d ≠ '^' := digit_ne hd (by decide)
  have h2 : d ≠ '>' := digit_ne hd (by decide)
  have h3 : d ≠ '<' := digit_ne hd (by decide)
  unfold Shaped
  split <;> simp_all [StartsDigit]

theorem shaped_head {c : Str} (h : Shaped c) : ∃ d tail, c = d :: tail ∧ isSpace d = false ∧
    d ≠ 'a' ∧ d ≠ '*' := by
  unfold Shaped at h
  split at h
  iterate 5 exact ⟨_, _, rfl, by decide, by decide, by decide⟩
  obtain ⟨d, tail, rfl, hd⟩ := h
  exact ⟨d, tail, rfl, digit_not_space hd, digit_ne hd (by decide), digit_ne hd (by decide)⟩

theorem shaped_compare {s : Str} (h : StartsDigit s) :
    Shaped ('<' :: s) ∧ Shaped ('>' :: s) ∧ Shaped ('<' :: '=' :: s) ∧
      Shaped ('>' :: '=' :: s) := by
  obtain ⟨d, tail, rfl, hd⟩ := h
  have notEq : d ≠ '=' := digit_ne hd (by decide)
  have digits : StartsDigit (d :: tail) := ⟨d, tail, rfl, hd⟩
  refine ⟨?_, ?_, digits, digits⟩
  all_goals
    unfold Shaped
    split <;> simp_all

/-- What follows the first token of a shaped text does not change its shape. -/
theorem shaped_append {p u : Str} (h : Shaped p) (_brk : AtBreak u) : Shaped (p ++ u) := by
  unfold Shaped at h
  split at h
  · exact startsDigit_append h u
  · exact startsDigit_append h u
  · exact (shaped_compare (startsDigit_append h u)).2.1
  · exact startsDigit_append h u
  · exact (shaped_compare (startsDigit_append h u)).1
  · exact shaped_of_digit (startsDigit_append h u)

theorem stripRepeated_digit {a b : Char} {s : Str} (h : StartsDigit s) (ha : a.isDigit = false) :
    stripRepeated a b s = s := by
  obtain ⟨d, tail, rfl, hd⟩ := h
  have : d ≠ a := digit_ne hd ha
  cases tail <;> simp [stripRepeated, this]

theorem dropWhile_digit {x : Char} {s : Str} (h : StartsDigit s) (hx : x.isDigit = false) :
    s.dropWhile (· == x) = s := by
  obtain ⟨d, tail, rfl, hd⟩ := h
  simp [digit_ne hd hx]

theorem trim_operand {s pre : Str} (h : StartsDigit s)
    (last : ∀ c, (pre ++ s).getLast? = some c → isSpace c = false) : trim s = s := by
  obtain ⟨d, tail, rfl, hd⟩ := h
  refine trim_eq_self (fun c hc => ?_) (fun c hc => last c ?_)
  · simp only [List.head?_cons, Option.some.injEq] at hc
    exact hc ▸ digit_not_space hd
  · simp [List.getLast?_append, hc]

theorem matchesCaret_iff (v floor : Str) :
    matchesCaret v floor = true ↔
      compareVersions v floor ≠ .lt ∧ DartSameSeries (caretParts v) (caretParts floor) := by
  unfold matchesCaret DartSameSeries
  split
  · simp only [Bool.and_eq_true, bne_iff_ne, ne_eq]
    refine and_congr_right fun _ => ?_
    split <;> simp_all
  · rename_i h
    split
    · rename_i h1 h2
      exact (h _ _ _ _ h1 h2).elim
    · simp

theorem sameCore_iff (a b : Str) :
    sameCore a b = true ↔ padCmp compare 0 (parse a).core (parse b).core = .eq := by
  simp [sameCore]

theorem isPrerelease_iff (a : Str) : isPrerelease a = true ↔ (parse a).pre ≠ none := by
  simp [isPrerelease, Option.isSome_iff_ne_none]

theorem floor_iff (t b : Str) :
    hasPrereleaseFloorOf t b = true ↔ DartPreReleaseFloor (splitWhitespace t) b := by
  simp only [hasPrereleaseFloorOf, DartPreReleaseFloor, DartPreReleaseAt, List.any_eq_true,
    List.mem_filter, bne_iff_ne, ne_eq, Bool.and_eq_true, isPrerelease_iff, sameCore_iff,
    and_assoc]
  rfl

theorem tighter_iff (t b : Str) :
    hasTighterMaximum t b = true ↔ DartTighterMaximum (splitWhitespace t) b := by
  simp only [hasTighterMaximum, DartTighterMaximum, List.any_eq_true, List.mem_filter, bne_iff_ne,
    ne_eq, beq_iff_eq, and_assoc]
  rfl

theorem excluded_iff (v a t : Str) :
    isExcludedPrerelease v a t = true ↔
      IsDartPreReleaseOf v a ∧ ¬DartPreReleaseFloor (splitWhitespace t) a ∧
        ¬DartTighterMaximum (splitWhitespace t) a := by
  have no : isPrerelease a = false ↔ (parse a).pre = none := by
    simp [isPrerelease]
  simp only [isExcludedPrerelease, IsDartPreReleaseOf, Bool.and_eq_true, Bool.not_eq_true',
    isPrerelease_iff, sameCore_iff, no, ← floor_iff, ← tighter_iff, Bool.not_eq_true,
    List.contains_eq_mem, decide_eq_false_iff_not]
  constructor
  · rintro ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h6⟩, h5⟩
    exact ⟨⟨h3, h1, h2, h4⟩, h5, h6⟩
  · rintro ⟨⟨h3, h1, h2, h4⟩, h5, h6⟩
    exact ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h6⟩, h5⟩

theorem matchSingle_iff (v t : Str) {c : Str} (shaped : Shaped c)
    (last : ∀ x, c.getLast? = some x → isSpace x = false) :
    matchSingle v t c = true ↔ DartInClause v (splitWhitespace t) c := by
  have whole : trim c = c := by
    obtain ⟨d, tail, rfl, hd, _⟩ := shaped_head shaped
    refine trim_eq_self (fun x hx => ?_) last
    simp only [List.head?_cons, Option.some.injEq] at hx
    exact hx ▸ hd
  unfold matchSingle
  rw [whole]
  unfold Shaped at shaped
  split at shaped
  · rename_i rest
    have : rest.dropWhile (· == '^') = rest := dropWhile_digit shaped (by decide)
    simp only [this, matchesCaret_iff, DartInClause]
  · rename_i rest
    have e := trim_operand (pre := ['>', '=']) shaped last
    simp [DartInClause, stripRepeated_digit shaped, e]
  · rename_i rest ne
    have e := trim_operand (pre := ['>']) shaped last
    have d := dropWhile_digit (x := '>') shaped (by decide)
    obtain ⟨x, tail, rfl, hx⟩ := shaped
    have : x ≠ '=' := digit_ne hx (by decide)
    simp [DartInClause, d, e]
  · rename_i rest
    have e := trim_operand (pre := ['<', '=']) shaped last
    simp [DartInClause, stripRepeated_digit shaped, e]
  · rename_i rest ne
    have e := trim_operand (pre := ['<']) shaped last
    have d := dropWhile_digit (x := '<') shaped (by decide)
    obtain ⟨x, tail, rfl, hx⟩ := shaped
    have : x ≠ '=' := digit_ne hx (by decide)
    simp [DartInClause, d, e, ← excluded_iff]
  · simp [DartInClause]

theorem isOperand_spec {s : Str} (h : isOperand s = true) :
    StartsDigit s ∧ ∀ c ∈ s, operandChar c = true := by
  simp only [isOperand, Bool.and_eq_true, List.all_eq_true] at h
  obtain ⟨first, all⟩ := h
  refine ⟨?_, all⟩
  cases s with
  | nil => simp at first
  | cons d tail => exact ⟨d, tail, rfl, by simpa using first⟩

theorem isDartOperator_cases {op : Str} (h : isDartOperator op = true) :
    op = [] ∨ op = ['<'] ∨ op = ['>'] ∨ op = ['<', '='] ∨ op = ['>', '='] ∨ op = ['^'] := by
  simpa [isDartOperator] using h

theorem endsOperator_operand {s : Str} (ne : s ≠ []) (all : ∀ c ∈ s, operandChar c = true)
    (pre : Str) : endsOperator (pre ++ s) = false := by
  have h := all _ (List.getLast_mem ne)
  have plain := (operandChar_plain h).2
  simp only [isOperatorChar, Bool.or_eq_false_iff] at plain
  simp [endsOperator, List.getLast?_append, List.getLast?_eq_some_getLast ne, plain]

/-- Accepted tokens merge into shaped clauses; after a detached operator the next one starts
with its operand. -/
theorem merged_shaped (tokens : List Str) (detached : Bool) (ne : ∀ t ∈ tokens, t ≠ [])
    (ok : comparatorTokens detached tokens = true) :
    (∀ p ∈ mergeTokens tokens, Shaped p) ∧
      (detached = true → ∃ p tail, mergeTokens tokens = p :: tail ∧ StartsDigit p) := by
  induction tokens generalizing detached with
  | nil => simp_all [comparatorTokens, mergeTokens]
  | cons token rest ih =>
    have ne' : ∀ t ∈ rest, t ≠ [] := fun t ht => ne t (List.mem_cons_of_mem _ ht)
    have split : token = token.takeWhile isOperatorChar ++ token.dropWhile isOperatorChar :=
      List.takeWhile_append_dropWhile.symm
    simp only [comparatorTokens, Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true'] at ok
    obtain ⟨⟨known, free⟩, after⟩ := ok
    generalize token.takeWhile isOperatorChar = op at split known free
    generalize token.dropWhile isOperatorChar = operand at split after
    cases operand with
    | cons d ds =>
      simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true] at after
      obtain ⟨⟨x, tail, hx, hd⟩, all⟩ := isOperand_spec after.1
      have ends : endsOperator token = false := by
        rw [split]; exact endsOperator_operand (by simp) all op
      have digits : StartsDigit (d :: ds) := ⟨x, tail, hx, hd⟩
      have own : Shaped token := by
        rw [split]
        rcases isDartOperator_cases known with h | h | h | h | h | h <;> subst h
        · exact shaped_of_digit digits
        · exact (shaped_compare digits).1
        · exact (shaped_compare digits).2.1
        · exact (shaped_compare digits).2.2.1
        · exact (shaped_compare digits).2.2.2
        · exact digits
      have later := ih false ne' after.2
      simp only [mergeTokens, ends, Bool.false_eq_true, ↓reduceIte]
      refine ⟨fun p hp => ?_, fun h => ?_⟩
      · rcases List.mem_cons.mp hp with rfl | hp
        · exact own
        · exact later.1 p hp
      · have empty : op = [] := by
          rcases free with f | f
          · simp [h] at f
          · simpa using f
        refine ⟨token, _, rfl, ?_⟩
        rw [split, empty]
        exact digits
    | nil =>
      simp only [List.isEmpty_nil, ↓reduceIte] at after
      rw [List.append_nil] at split
      subst split
      have nonempty : token ≠ [] := ne token (List.mem_cons_self ..)
      have notDetached : detached = false := by
        rcases free with f | f
        · exact f
        · exact absurd (by simpa using f) nonempty
      have later := ih true ne' after
      obtain ⟨next, tail, eq, digits⟩ := later.2 rfl
      refine ⟨?_, fun h => by simp [notDetached] at h⟩
      have others : ∀ p ∈ tail, Shaped p := fun p hp =>
        later.1 p (eq ▸ List.mem_cons_of_mem _ hp)
      rcases isDartOperator_cases known with h | h | h | h | h | h
      · exact absurd h nonempty
      all_goals subst h
      · have ends : endsOperator ['<'] = true := by decide
        simp only [mergeTokens, ends, ↓reduceIte, eq]
        intro p hp
        rcases List.mem_cons.mp hp with rfl | hp
        · exact (shaped_compare digits).1
        · exact others p hp
      · have ends : endsOperator ['>'] = true := by decide
        simp only [mergeTokens, ends, ↓reduceIte, eq]
        intro p hp
        rcases List.mem_cons.mp hp with rfl | hp
        · exact (shaped_compare digits).2.1
        · exact others p hp
      · have ends : endsOperator ['<', '='] = true := by decide
        simp only [mergeTokens, ends, ↓reduceIte, eq]
        intro p hp
        rcases List.mem_cons.mp hp with rfl | hp
        · exact (shaped_compare digits).2.2.1
        · exact others p hp
      · have ends : endsOperator ['>', '='] = true := by decide
        simp only [mergeTokens, ends, ↓reduceIte, eq]
        intro p hp
        rcases List.mem_cons.mp hp with rfl | hp
        · exact (shaped_compare digits).2.2.2
        · exact others p hp
      · have ends : endsOperator ['^'] = true := by decide
        simp only [mergeTokens, ends, ↓reduceIte, eq]
        intro p hp
        rcases List.mem_cons.mp hp with rfl | hp
        · exact digits
        · exact others p hp

theorem splitWhitespace_mem {s p : Str} (h : p ∈ splitWhitespace s) : p ≠ [] ∧ Solid p := by
  induction hn : s.length using Nat.strongRecOn generalizing s with
  | ind n ih =>
    subst hn
    cases s with
    | nil => simp [splitWhitespace_nil] at h
    | cons c cs =>
      cases hc : isSpace c with
      | true =>
        rw [splitWhitespace_space hc] at h
        exact ih _ (by simp) h rfl
      | false =>
        obtain ⟨token, rest, eq, ne, solid, brk⟩ := first_token hc cs
        rw [eq, splitWhitespace_token ne solid brk] at h
        rcases List.mem_cons.mp h with rfl | h
        · exact ⟨ne, solid⟩
        · have := List.length_pos_iff.mpr ne
          exact ih rest.length (by rw [eq, List.length_append]; omega) h rfl

theorem drop_getLast (s : Str) (flag : Bool) {c : Char} (h : s.getLast? = some c)
    (hc : isSpace c = false) : (dropSpaceAfterOperator flag s).getLast? = some c := by
  induction s generalizing flag with
  | nil => simp at h
  | cons d ds ih =>
    cases ds with
    | nil =>
      simp only [List.getLast?_singleton, Option.some.injEq] at h
      subst h
      simp [dropSpaceAfterOperator, hc]
    | cons e es =>
      rw [List.getLast?_cons_cons] at h
      unfold dropSpaceAfterOperator
      split
      · exact ih _ h
      · simp [List.getLast?_cons, ih _ h]

/-- The clauses of an accepted text are shaped and end in no whitespace. -/
theorem accepted_clauses {r : Str}
    (ne : (splitWhitespace (separateClauses (trim r))).isEmpty = false)
    (ok : comparatorTokens false (splitWhitespace (separateClauses (trim r))) = true) :
    Shaped (normalize r) ∧ (∀ x, (normalize r).getLast? = some x → isSpace x = false) ∧
      ∀ p ∈ splitWhitespace (normalize r), Shaped p := by
  have pieces : ∀ p ∈ splitWhitespace (normalize r), Shaped p := by
    rw [split_normalize]
    exact (merged_shaped _ false (fun t ht => (splitWhitespace_mem ht).1) ok).1
  have nonempty : trim r ≠ [] := by
    intro h
    simp [h, separateClauses, separateFrom, splitWhitespace_nil] at ne
  obtain ⟨c, cs, hs⟩ := List.exists_cons_of_ne_nil nonempty
  have hc : isSpace c = false := trim_head (s := r) (by simp [hs])
  have start : ∃ tail, normalize r = c :: tail := by
    have first : startsClause ' ' c = false := by
      simp [startsClause, show isSpace ' ' = true by decide]
    simp [normalize, hs, dropSpaceAfterOperator, separateClauses, separateFrom, first]
  obtain ⟨tail, ht⟩ := start
  refine ⟨?_, fun x hx => ?_, pieces⟩
  · obtain ⟨token, rest, eq, tne, solid, brk⟩ := first_token hc tail
    rw [ht, eq]
    refine shaped_append (pieces token ?_) brk
    rw [ht, eq, splitWhitespace_token tne solid brk]
    exact List.mem_cons_self ..
  · obtain ⟨y, hy⟩ : ∃ y, (trim r).getLast? = some y :=
      ⟨_, List.getLast?_eq_some_getLast nonempty⟩
    have hy' := trim_last hy
    rw [normalize, separateClauses, separate_getLast, drop_getLast _ _ hy hy'] at hx
    exact Option.some.inj hx ▸ hy'

theorem matches_iff (v : Str) {t : Str} (shaped : Shaped t)
    (pieces : ∀ p ∈ splitWhitespace t, Shaped p) (single : isCaretCombined t = false) :
    matchesNormalized v t = true ↔
      ∀ clause ∈ dartClauses t, DartInClause v (dartClauses t) clause := by
  have other : (t.isEmpty || t == "any".toList || t == "*".toList) = false := by
    obtain ⟨d, tail, rfl, _, ha, hs⟩ := shaped_head shaped
    simp [ha, hs, show "any".toList = ['a', 'n', 'y'] from rfl,
      show "*".toList = ['*'] from rfl]
  unfold matchesNormalized dartClauses
  simp only [other, Bool.false_eq_true, ↓reduceIte, single, Bool.not_false, Bool.true_and]
  rw [List.all_eq_true]
  refine forall_congr' fun p => imp_congr_right fun hp => ?_
  have solid := (splitWhitespace_mem hp).2
  exact matchSingle_iff v t (pieces p hp) fun x hx => solid x (List.mem_of_getLast? hx)

end Clauses

theorem dartDenotation : Deps.Spec.dartDenotation := by
  intro r ⟨recognised, bounded⟩ v
  simp only [Dart.recognised, Bool.and_eq_true] at recognised
  obtain ⟨⟨_, placeholder⟩, text⟩ := recognised
  simp only [recognisedText, Bool.or_eq_true, beq_iff_eq, Bool.and_eq_true,
    Bool.not_eq_true', show "any".toList = ['a', 'n', 'y'] from rfl] at text
  obtain ⟨single, text⟩ := text
  have resolved : hasPlaceholder r = false := by simpa using placeholder
  refine ⟨?_, by
    simp [compiledMatches, compiles, isUnresolved, satisfies, bounded, resolved, single]⟩
  simp only [satisfies, bounded, Bool.true_and]
  have whole : separateClauses (trim r) = ['a', 'n', 'y'] → trim r = ['a', 'n', 'y'] := by
    intro h
    have last := congrArg List.length h
    have grows : ∀ (s : Str) (p : Char), separateFrom p s = s ∨
        ' ' ∈ separateFrom p s := by
      intro s
      induction s with
      | nil => exact fun _ => .inl rfl
      | cons c cs ih =>
        intro p
        unfold separateFrom
        split
        · exact .inr (List.mem_cons_self ..)
        · exact (ih c).imp (congrArg (c :: ·)) (List.mem_cons_of_mem _)
    rcases grows (trim r) ' ' with same | space
    · rw [← same]; exact h
    · rw [show separateFrom ' ' (trim r) = _ from h] at space
      exact absurd space (by decide)
  rcases text with any | ⟨ne, ok⟩
  · have trimmed := whole any
    have : normalize r = ['a', 'n', 'y'] := by rw [normalize, trimmed]; decide
    simp only [trimmed, true_or, iff_true, this]
    simp [matchesNormalized, show "any".toList = ['a', 'n', 'y'] from rfl]
  · have notAny : trim r ≠ ['a', 'n', 'y'] := by
      intro h
      rw [h] at ok
      exact absurd ok (by decide)
    obtain ⟨shaped, _, pieces⟩ := accepted_clauses ne ok
    simp only [notAny, false_or]
    exact matches_iff v shaped pieces single

theorem dartCaretCombined : Deps.Spec.dartCaretCombined := by
  intro r v caret two
  have combined : isCaretCombined (normalize r) = true := by
    simp only [isCaretCombined, Bool.and_eq_true, List.contains_eq_mem, decide_eq_true_eq]
    exact ⟨caret, two⟩
  have other : ((normalize r).isEmpty || normalize r == "any".toList ||
      normalize r == "*".toList) = false := by
    simp only [Bool.or_eq_false_iff, beq_eq_false_iff_ne, ne_eq,
      show "any".toList = ['a', 'n', 'y'] from rfl, show "*".toList = ['*'] from rfl]
    refine ⟨⟨?_, fun h => ?_⟩, fun h => ?_⟩
    · cases h : normalize r with
      | nil => rw [h] at caret; simp at caret
      | cons c cs => rfl
    · rw [h] at caret; exact absurd caret (by decide)
    · rw [h] at caret; exact absurd caret (by decide)
  refine ⟨?_, ?_, ?_⟩
  · simp [Dart.recognised, recognisedText, combined]
  · simp only [satisfies, matchesNormalized, other, Bool.false_eq_true, ↓reduceIte, combined,
      Bool.not_true, Bool.false_and, Bool.and_false]
  · simp [compiledMatches, compiles, isUnresolved, combined]

section Documented

theorem operand_facts {a : Str} (h : IsDartOperand a) :
    StartsDigit a ∧ Solid a ∧ ∀ c ∈ a, operandChar c = true := by
  obtain ⟨first, all⟩ := h
  have all' : ∀ c ∈ a, operandChar c = true := List.all_eq_true.mp all
  refine ⟨?_, fun c hc => (operandChar_plain (all' c hc)).1, all'⟩
  cases a with
  | nil => simp at first
  | cons d tail => exact ⟨d, tail, rfl, by simpa using first⟩

theorem operand_separate {a : Str} (all : ∀ c ∈ a, operandChar c = true) (p : Char) :
    separateFrom p a = a := by
  refine separate_plain (fun c hc => ?_) p
  have h := (operandChar_plain (all c hc)).2
  simp only [isOperatorChar, Bool.or_eq_false_iff] at h
  obtain ⟨⟨⟨⟨⟨lt, gt⟩, _⟩, _⟩, caret⟩, _⟩ := h
  simp [lt, gt, caret]

theorem normalize_solid {s : Str} (h : Solid s) (one : separateClauses s = s) :
    normalize s = s := by
  rw [normalize, trim_of_no_space h, drop_solid h, one]

/-- A requirement that normalizes to one clause means that clause. -/
theorem means_normalized {v r s : Str} (same : normalize r = s) (solid : Solid s)
    (shaped : Shaped s) {meaning : Prop} (h : DartInClause v [s] s ↔ meaning) :
    DartMeans v r meaning := by
  intro ⟨_, bounded⟩
  have other : (s.isEmpty || s == "any".toList || s == "*".toList) = false := by
    obtain ⟨d, tail, rfl, _, ha, hs⟩ := shaped_head shaped
    simp [ha, hs, show "any".toList = ['a', 'n', 'y'] from rfl,
      show "*".toList = ['*'] from rfl]
  have ne : s ≠ [] := by
    obtain ⟨d, tail, rfl, _⟩ := shaped_head shaped
    simp
  have tokens : splitWhitespace s = [s] := by
    have h := splitWhitespace_token (rest := []) ne solid (by simp [AtBreak])
    rwa [List.append_nil, splitWhitespace_nil] at h
  have single : isCaretCombined s = false := by
    simp [isCaretCombined, tokens]
  have last : ∀ x, s.getLast? = some x → isSpace x = false :=
    fun x hx => solid x (List.mem_of_getLast? hx)
  simp only [satisfies, bounded, Bool.true_and, same, matchesNormalized, other,
    Bool.false_eq_true, ↓reduceIte, single, Bool.not_false, tokens, List.all_cons, List.all_nil,
    Bool.and_true, matchSingle_iff v s shaped last, h]

/-- A one-clause requirement means its clause. -/
theorem means_clause {v r : Str} (solid : Solid r) (one : separateClauses r = r)
    (shaped : Shaped r) {meaning : Prop} (h : DartInClause v [r] r ↔ meaning) :
    DartMeans v r meaning :=
  means_normalized (normalize_solid solid one) solid shaped h

theorem solid_cons {c : Char} {s : Str} (hc : isSpace c = false) (h : Solid s) :
    Solid (c :: s) := fun x hx =>
  (List.mem_cons.mp hx).elim (fun e => e ▸ hc) (h x)

/-- `>=a <b`, spaced or not, normalizes to the spaced text, which means the range. -/
theorem range_normalized {v a b : Str} (ha : IsDartOperand a) (hb : IsDartOperand b) :
    normalize (['>', '='] ++ a ++ [' ', '<'] ++ b) =
        (['>', '='] ++ a) ++ ' ' :: '<' :: b ∧
      normalize (['>', '='] ++ a ++ ['<'] ++ b) = (['>', '='] ++ a) ++ ' ' :: '<' :: b ∧
      (matchesNormalized v ((['>', '='] ++ a) ++ ' ' :: '<' :: b) = true ↔
        compareVersions v a ≠ .lt ∧ compareVersions v b = .lt ∧
          ¬(IsDartPreReleaseOf v b ∧ ¬DartPreReleaseAt a b)) := by
  obtain ⟨da, sa, ca⟩ := operand_facts ha
  obtain ⟨db, sb, cb⟩ := operand_facts hb
  have nea : a ≠ [] := by obtain ⟨d, t, rfl, _⟩ := da; simp
  have neb : b ≠ [] := by obtain ⟨d, t, rfl, _⟩ := db; simp
  have lower : Solid (['>', '='] ++ a) := solid_cons (by decide) (solid_cons (by decide) sa)
  have upper : Solid ('<' :: b) := solid_cons (by decide) sb
  have lowerEnd : endsOperator (['>', '='] ++ a) = false := endsOperator_operand nea ca _
  have lowerLast : ∀ x, (['>', '='] ++ a).getLast? = some x → isSpace x = false :=
    fun x hx => lower x (List.mem_of_getLast? hx)
  have upperLast : ∀ x, ('<' :: b).getLast? = some x → isSpace x = false :=
    fun x hx => upper x (List.mem_of_getLast? hx)
  have space : isSpace ' ' = true := by decide
  have bEnd : ∀ (x : Char) (pre : Str), (pre ++ '<' :: b).getLast? = some x → isSpace x = false := by
    intro x pre hx
    refine upperLast x ?_
    rw [List.getLast?_append] at hx
    simpa [List.getLast?_cons] using hx
  have trimmed : ∀ mid : Str,
      trim ((['>', '='] ++ a) ++ (mid ++ '<' :: b)) = (['>', '='] ++ a) ++ (mid ++ '<' :: b) := by
    intro mid
    refine trim_eq_self (fun x hx => ?_) (fun x hx => ?_)
    · simp only [List.cons_append, List.head?_cons, Option.some.injEq] at hx
      subst hx
      decide
    · rw [← List.append_assoc] at hx
      exact bEnd x _ hx
  have head : separateFrom ' ' (['>', '='] ++ a) = ['>', '='] ++ a := by
    have first : startsClause ' ' '>' = false := by decide
    have second : startsClause '>' '=' = false := by decide
    simp only [List.cons_append, List.nil_append, separateFrom, first, second, Bool.false_eq_true,
      ↓reduceIte, operand_separate ca]
  have tail : separateFrom ' ' ('<' :: b) = '<' :: b := by
    have first : startsClause ' ' '<' = false := by decide
    simp only [separateFrom, first, Bool.false_eq_true, ↓reduceIte, operand_separate cb]
  have keep : dropSpaceAfterOperator false ('<' :: b) = '<' :: b := drop_solid upper false
  obtain ⟨last, hlast⟩ : ∃ y, (['>', '='] ++ a).getLast? = some y :=
    ⟨_, List.getLast?_eq_some_getLast (by simp)⟩
  have lastPlain : isSpace last = false ∧
      (last == '<' || last == '>' || last == '=' || last == '^') = false := by
    refine ⟨lowerLast _ hlast, ?_⟩
    have m : last ∈ a := by
      rw [List.getLast?_append, List.getLast?_eq_some_getLast nea] at hlast
      exact Option.some.inj hlast ▸ List.getLast_mem nea
    have h := (operandChar_plain (ca _ m)).2
    simp only [isOperatorChar, Bool.or_eq_false_iff] at h
    obtain ⟨⟨⟨⟨⟨lt, gt⟩, eq⟩, _⟩, caret⟩, _⟩ := h
    simp [lt, gt, eq, caret]
  have tokens : splitWhitespace ((['>', '='] ++ a) ++ ' ' :: '<' :: b) =
      [['>', '='] ++ a, '<' :: b] := by
    rw [splitWhitespace_token (by simp) lower (by simp [AtBreak, space]),
      splitWhitespace_space space]
    have h := splitWhitespace_token (token := '<' :: b) (rest := []) (by simp) upper
      (by simp [AtBreak])
    rw [List.append_nil] at h
    rw [h, splitWhitespace_nil]
  have other : ((['>', '='] ++ a) ++ ' ' :: '<' :: b).isEmpty = false ∧
      (((['>', '='] ++ a) ++ ' ' :: '<' :: b) == "any".toList) = false ∧
      (((['>', '='] ++ a) ++ ' ' :: '<' :: b) == "*".toList) = false := by
    simp [show "any".toList = ['a', 'n', 'y'] from rfl, show "*".toList = ['*'] from rfl]
  have single : isCaretCombined ((['>', '='] ++ a) ++ ' ' :: '<' :: b) = false := by
    have none : '^' ∉ (['>', '='] ++ a) ++ ' ' :: '<' :: b := by
      intro m
      have plain : ∀ s : Str, (∀ c ∈ s, operandChar c = true) → '^' ∉ s :=
        fun s all m => absurd (all _ m) (by decide)
      simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at m
      rcases m with ((h | h) | h) | h | h | h
      · exact absurd h (by decide)
      · exact absurd h (by decide)
      · exact plain a ca h
      · exact absurd h (by decide)
      · exact absurd h (by decide)
      · exact plain b cb h
    simp only [isCaretCombined, List.contains_eq_mem, none, decide_false, Bool.false_and]
  have first : Shaped (['>', '='] ++ a) := da
  have second : Shaped ('<' :: b) := (shaped_compare db).1
  have floor : DartPreReleaseFloor [['>', '='] ++ a, '<' :: b] b ↔ DartPreReleaseAt a b := by
    obtain ⟨d, t, rfl, hd⟩ := da
    have h1 : d ≠ '>' := digit_ne hd (by decide)
    have h2 : d ≠ '=' := digit_ne hd (by decide)
    simp [DartPreReleaseFloor, h1, h2]
  have tight : ¬DartTighterMaximum [['>', '='] ++ a, '<' :: b] b := by
    obtain ⟨d, t, rfl, hd⟩ := db
    have h1 : d ≠ '<' := digit_ne hd (by decide)
    have h2 : d ≠ '=' := digit_ne hd (by decide)
    simp [DartTighterMaximum, h1, h2, total_dart.refl]
  have below : DartInClause v [['>', '='] ++ a, '<' :: b] ('<' :: b) ↔
      compareVersions v b = .lt ∧ ¬(IsDartPreReleaseOf v b ∧ ¬DartPreReleaseAt a b) := by
    rw [← floor]
    obtain ⟨d, t, rfl, hd⟩ := db
    have : d ≠ '=' := digit_ne hd (by decide)
    simp only [List.cons_append, List.nil_append] at tight ⊢
    have loose := iff_false_intro tight
    simp [DartInClause, this, loose]
  have lowerIn : DartInClause v [['>', '='] ++ a, '<' :: b] (['>', '='] ++ a) ↔
      compareVersions v a ≠ .lt := by
    simp [DartInClause]
  refine ⟨?_, ?_, ?_⟩
  · have text : ['>', '='] ++ a ++ [' ', '<'] ++ b =
        (['>', '='] ++ a) ++ ([' '] ++ '<' :: b) := by simp
    have between : dropSpaceAfterOperator false (' ' :: '<' :: b) = ' ' :: '<' :: b := by
      have step : dropSpaceAfterOperator false (' ' :: '<' :: b) =
          ' ' :: dropSpaceAfterOperator false ('<' :: b) := by
        simp [dropSpaceAfterOperator]
      rw [step, keep]
    have gap : separateFrom last (' ' :: '<' :: b) = ' ' :: '<' :: b := by
      have one : startsClause last ' ' = false := by simp [startsClause]
      have two : startsClause ' ' '<' = false := by decide
      simp only [separateFrom, one, two, Bool.false_eq_true, ↓reduceIte, operand_separate cb]
    rw [normalize, text, trimmed, drop_token (by simp) lower, lowerEnd,
      show [' '] ++ '<' :: b = ' ' :: '<' :: b from rfl, between, separateClauses,
      separate_append, head, hlast, Option.getD_some, gap]
  · have text : ['>', '='] ++ a ++ ['<'] ++ b = (['>', '='] ++ a) ++ ([] ++ '<' :: b) := by simp
    have gap : separateFrom last ('<' :: b) = ' ' :: '<' :: b := by
      have one : startsClause last '<' = true := by
        simp only [startsClause, lastPlain.1, lastPlain.2, Bool.not_false, Bool.and_true]
        decide
      simp only [separateFrom, one, ↓reduceIte, operand_separate cb]
    rw [normalize, text, trimmed, drop_token (by simp) lower, lowerEnd, List.nil_append, keep,
      separateClauses, separate_append, head, hlast, Option.getD_some, gap]
  · simp only [matchesNormalized, other.1, other.2.1, other.2.2, Bool.or_self, Bool.false_eq_true,
      ↓reduceIte, single, Bool.not_false, Bool.true_and, tokens, List.all_cons, List.all_nil,
      Bool.and_true, Bool.and_eq_true, matchSingle_iff v _ first lowerLast,
      matchSingle_iff v _ second upperLast, below, lowerIn]

theorem range_means {v r a b : Str} (ha : IsDartOperand a) (hb : IsDartOperand b)
    (same : normalize r = (['>', '='] ++ a) ++ ' ' :: '<' :: b) :
    DartMeans v r (compareVersions v a ≠ .lt ∧ compareVersions v b = .lt ∧
      ¬(IsDartPreReleaseOf v b ∧ ¬DartPreReleaseAt a b)) := by
  intro ⟨_, bounded⟩
  simp only [satisfies, bounded, Bool.true_and, same]
  exact (range_normalized ha hb).2.2

theorem documentedComparators : dartDocumentedComparators := by
  intro v a b ha hb
  obtain ⟨da, sa, ca⟩ := operand_facts ha
  have h1 : isSpace '>' = false := by decide
  have h2 : isSpace '<' = false := by decide
  have h3 : isSpace '=' = false := by decide
  obtain ⟨d, tail, eq, hd⟩ := da
  have notEq : d ≠ '=' := digit_ne hd (by decide)
  have notCaret : d ≠ '^' := digit_ne hd (by decide)
  have notGreater : d ≠ '>' := digit_ne hd (by decide)
  have notLess : d ≠ '<' := digit_ne hd (by decide)
  have digits : StartsDigit a := ⟨d, tail, eq, hd⟩
  have g : startsClause ' ' '>' = false := by decide
  have l : startsClause ' ' '<' = false := by decide
  have ge : startsClause '>' '=' = false := by decide
  have le : startsClause '<' '=' = false := by decide
  have plain := operand_separate ca
  have less : DartMeans v (['<'] ++ a) (compareVersions v a = .lt ∧ ¬IsDartPreReleaseOf v a) := by
    refine means_clause (solid_cons h2 sa) (by simp [separateClauses, separateFrom, l, plain])
      (shaped_compare digits).1 ?_
    have floor : ¬DartPreReleaseFloor ['<' :: a] a := by simp [DartPreReleaseFloor]
    have tight : ¬DartTighterMaximum ['<' :: a] a := by
      have self : compareVersions a a = .eq := total_dart.refl a
      have bare : a.dropWhile (fun c => c == '<' || c == '=') = a := by
        rw [eq]
        exact List.dropWhile_cons_of_neg (by simp [notLess, notEq])
      simp [DartTighterMaximum, bare, self]
    rw [eq] at floor tight ⊢
    simp [DartInClause, notEq, floor, tight]
  have spaced := range_normalized (v := v) ha hb
  refine ⟨means_clause sa (plain _) (shaped_of_digit digits)
      (by simp [eq, DartInClause, notCaret, notGreater, notLess]),
    means_clause (solid_cons h1 sa) (by simp [separateClauses, separateFrom, g, plain])
      (shaped_compare digits).2.1 (by simp [eq, DartInClause, notEq]),
    means_clause (solid_cons h1 (solid_cons h3 sa))
      (by simp [separateClauses, separateFrom, g, ge, plain]) digits (by simp [DartInClause]),
    means_clause (solid_cons h2 (solid_cons h3 sa))
      (by simp [separateClauses, separateFrom, l, le, plain]) digits (by simp [DartInClause]),
    ?_, less, range_means ha hb spaced.1, range_means ha hb spaced.2.1⟩
  · intro ⟨_, bounded⟩
    have : satisfies v ['a', 'n', 'y'] = true := by
      simp only [satisfies, bounded, Bool.true_and]
      have same : normalize ['a', 'n', 'y'] = ['a', 'n', 'y'] := by decide
      simp [same, matchesNormalized, show "any".toList = ['a', 'n', 'y'] from rfl]
    simp [this]

theorem numeric_solid {s : Str} (h : isNumeric s = true) :
    ∀ c ∈ s, isSpace c = false ∧ c ≠ '.' := fun c hc =>
  have digit := (numeric_mem h).2 c hc
  ⟨digit_not_space digit, digit_ne digit (by decide)⟩

theorem leading_number {s : Str} (h : isNumeric s = true)
    (small : natOf s < 18446744073709551616) :
    parseU64 (s.takeWhile Char.isDigit) = some (natOf s) := by
  have all : s.takeWhile Char.isDigit = s := by
    simpa using List.takeWhile_append_of_pos (l₂ := []) (numeric_mem h).2
  simp [all, parseU64, h, small]

/-- The first two numbers of `x.y.…`. -/
theorem caretParts_two {x y rest : Str} (hx : isNumeric x = true) (hy : isNumeric y = true)
    (sx : natOf x < 18446744073709551616) (sy : natOf y < 18446744073709551616) :
    ∃ tail, caretParts (x ++ '.' :: y ++ '.' :: rest) = natOf x :: natOf y :: tail := by
  have dot : ∀ s : Str, isNumeric s = true → ∀ c ∈ s, (c == '.') = false := fun s hs c hc => by
    simpa using (numeric_solid hs c hc).2
  have split : splitOnP (· == '.') (x ++ '.' :: y ++ '.' :: rest) =
      x :: y :: splitOnP (· == '.') rest := by
    rw [List.append_assoc, List.cons_append, splitOnP_first (dot x hx) (by simp),
      splitOnP_first (dot y hy) (by simp)]
  unfold caretParts
  simp only [split, List.filterMap_cons, leading_number hx sx, leading_number hy sy]
  exact ⟨_, rfl⟩

theorem documentedCaret : dartDocumentedCaret := by
  intro a b c x y rest ha hb hc hx hy sa sb sx sy floor v
  have solidFloor : Solid floor := by
    intro z hz
    simp only [floor, List.mem_append, List.mem_cons] at hz
    rcases hz with (h | h | h) | h | h
    · exact (numeric_solid ha z h).1
    · subst h; decide
    · exact (numeric_solid hb z h).1
    · subst h; decide
    · exact (numeric_solid hc z h).1
  have digits : StartsDigit floor := by
    obtain ⟨ne, digits⟩ := numeric_mem ha
    obtain ⟨d, tail, eq⟩ := List.exists_cons_of_ne_nil ne
    exact ⟨d, tail ++ '.' :: b ++ '.' :: c, by simp [floor, eq], digits d (by simp [eq])⟩
  have solid : Solid ('^' :: floor) := solid_cons (by decide) solidFloor
  have spaced : separateClauses ('^' :: floor) = '^' :: floor ∧
      normalize ('^' :: ' ' :: floor) = '^' :: floor := by
    have ne : floor ≠ [] := by obtain ⟨d, t, e, _⟩ := digits; simp [e]
    have whole : trim ('^' :: ' ' :: floor) = '^' :: ' ' :: floor := by
      refine trim_eq_self (fun z hz => ?_) (fun z hz => ?_)
      · simp only [List.head?_cons, Option.some.injEq] at hz
        subst hz
        decide
      · rw [List.getLast?_cons_cons, List.getLast?_cons,
          List.getLast?_eq_some_getLast ne] at hz
        simp only [Option.getD_some, Option.some.injEq] at hz
        exact hz ▸ solidFloor _ (List.getLast_mem ne)
    have drop : dropSpaceAfterOperator true (' ' :: floor) =
        dropSpaceAfterOperator true floor := by
      simp [dropSpaceAfterOperator, show isSpace ' ' = true by decide]
    have keep : dropSpaceAfterOperator false ('^' :: ' ' :: floor) =
        '^' :: dropSpaceAfterOperator true (' ' :: floor) := by
      simp [dropSpaceAfterOperator]
    have first : startsClause ' ' '^' = false := by decide
    have rest : separateFrom '^' floor = floor := by
      refine separate_plain (fun z hz => ?_) _
      simp only [floor, List.mem_append, List.mem_cons] at hz
      have digit : ∀ s : Str, isNumeric s = true → z ∈ s →
          (z == '<' || z == '>' || z == '^') = false := fun s hs m => by
        have d := (numeric_mem hs).2 z m
        simp [digit_ne d (show ('<' : Char).isDigit = false by decide),
          digit_ne d (show ('>' : Char).isDigit = false by decide),
          digit_ne d (show ('^' : Char).isDigit = false by decide)]
      rcases hz with (h | h | h) | h | h
      · exact digit a ha h
      · subst h; decide
      · exact digit b hb h
      · subst h; decide
      · exact digit c hc h
    have one : separateClauses ('^' :: floor) = '^' :: floor := by
      simp only [separateClauses, separateFrom, first, Bool.false_eq_true, ↓reduceIte, rest]
    refine ⟨one, ?_⟩
    rw [normalize, whole, keep, drop, drop_solid solidFloor, one]
  obtain ⟨tail, hv⟩ := caretParts_two (rest := rest) hx hy sx sy
  obtain ⟨tail', hf⟩ := caretParts_two (rest := c) ha hb sa sb
  intro meaning
  have clause : DartInClause v ['^' :: floor] ('^' :: floor) ↔ meaning := by
    change _ ∧ DartSameSeries (caretParts v) (caretParts floor) ↔ _
    rw [show caretParts v = _ from hv, show caretParts floor = _ from hf]
    simp [meaning, DartSameSeries]
  exact ⟨means_clause solid spaced.1 digits clause, means_normalized spaced.2 solid digits clause⟩

end Documented

theorem dartDocumentedForms : Deps.Spec.dartDocumentedForms :=
  ⟨documentedComparators, documentedCaret⟩

theorem dartUpToDate : Deps.Spec.dartUpToDate := by
  intro g u w M m p n q hg hu hw hM hm hp hn hq
  exact heuristicCaretChecksUpperBound .nextBreaking Deps.Model.Dart.satisfies g u w M m p n q hg hu
    hw hM hm hp hn hq

end Deps.Proofs
