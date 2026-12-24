import Deps.Spec.RubyGems
import Deps.Proofs.Order
import Deps.Proofs.Interval

/-!
# Proofs for `Deps.Spec.RubyGems`
-/

namespace Deps.Proofs

open Deps.Model Deps.Model.RubyGems Deps.Spec

section Order

theorem total_token : IsTotalPreorder cmpToken := by
  have S := total_sum total_str (total_comap total_nat natOf)
  let f : Token → Str ⊕ Str := fun
    | .alpha t => .inl t
    | .num d => .inr d
  have h : cmpToken = fun a b =>
      sumCmp cmpStr (fun x y => compare (natOf x) (natOf y)) (f a) (f b) := by
    funext a b
    cases a <;> cases b <;> rfl
  rw [h]
  exact total_comap S f

theorem total_rubygems : IsTotalPreorder compareVersions :=
  total_comap (total_pad total_token (.num ['0'])) segments

end Order

theorem rubygemsTotalPreorder : Deps.Spec.rubygemsTotalPreorder :=
  total_rubygems

section Lists

theorem mapM_mem {α β : Type} {f : α → Option β} {l : List α} {ys : List β}
    (h : l.mapM f = some ys) :
    (∀ y ∈ ys, ∃ x ∈ l, f x = some y) ∧ (∀ x ∈ l, ∃ y ∈ ys, f x = some y) := by
  induction l generalizing ys with
  | nil =>
    simp at h
    subst h
    simp
  | cons x xs ih =>
    rw [List.mapM_cons] at h
    cases hx : f x with
    | none => simp [hx] at h
    | some y =>
      cases hxs : xs.mapM f with
      | none => simp [hx, hxs] at h
      | some zs =>
        simp [hx, hxs] at h
        subst h
        obtain ⟨back, forth⟩ := ih hxs
        refine ⟨fun w hw => ?_, fun w hw => ?_⟩
        · rcases List.mem_cons.mp hw with rfl | hw
          · exact ⟨x, List.mem_cons_self .., hx⟩
          · obtain ⟨u, hu, e⟩ := back w hw
            exact ⟨u, List.mem_cons_of_mem _ hu, e⟩
        · rcases List.mem_cons.mp hw with rfl | hw
          · exact ⟨y, List.mem_cons_self .., hx⟩
          · obtain ⟨u, hu, e⟩ := forth w hw
            exact ⟨u, List.mem_cons_of_mem _ hu, e⟩

theorem mem_splitOnP {p : Char → Bool} {s : Str} {c : Char} (h : c ∈ s) :
    p c = true ∨ ∃ piece ∈ splitOnP p s, c ∈ piece := by
  induction s with
  | nil => simp at h
  | cons d ds ih =>
    by_cases hd : p d = true
    · rw [splitOnP_cons_sep hd]
      rcases List.mem_cons.mp h with rfl | h
      · exact .inl hd
      · rcases ih h with sep | ⟨piece, mem, hc⟩
        · exact .inl sep
        · exact .inr ⟨piece, List.mem_cons_of_mem _ mem, hc⟩
    · cases split : splitOnP p ds with
      | nil => exact absurd split (splitOnP_ne_nil p ds)
      | cons first rest =>
        rw [splitOnP_cons_other (by simpa using hd) split]
        rcases List.mem_cons.mp h with rfl | h
        · exact .inr ⟨_, List.mem_cons_self .., List.mem_cons_self ..⟩
        · rcases ih h with sep | ⟨piece, mem, hc⟩
          · exact .inl sep
          · rw [split] at mem
            rcases List.mem_cons.mp mem with rfl | mem
            · exact .inr ⟨_, List.mem_cons_self .., List.mem_cons_of_mem _ hc⟩
            · exact .inr ⟨piece, List.mem_cons_of_mem _ mem, hc⟩

theorem splitOnP_first_piece {p : Char → Bool} {s : Str} {d : Char} {t : Str} {rest : List Str}
    (h : splitOnP p s = (d :: t) :: rest) : ∃ s', s = d :: s' := by
  cases s with
  | nil => simp [splitOnP] at h
  | cons c cs =>
    by_cases hc : p c = true
    · rw [splitOnP_cons_sep hc] at h
      cases h
    · cases split : splitOnP p cs with
      | nil => exact absurd split (splitOnP_ne_nil p cs)
      | cons first more =>
        rw [splitOnP_cons_other (by simpa using hc) split] at h
        cases h
        exact ⟨cs, rfl⟩

end Lists

section Trimmed

theorem trim_cons_space {c : Char} (h : isSpace c = true) (s : Str) : trim (c :: s) = trim s := by
  simp [trim, trimStart, h]

theorem trim_snoc_space {c : Char} (h : isSpace c = true) (s : Str) :
    trim (s ++ [c]) = trim s := by
  simp only [trim, trimStart, List.dropWhile_append]
  split
  · rename_i empty
    rw [List.isEmpty_iff] at empty
    simp [empty, h]
  · simp [h]

theorem pieces_cons_space {c : Char} (h : isSpace c = true) (sep : (c == ',') = false) (s : Str) :
    (splitOnP (· == ',') (c :: s)).map trim = (splitOnP (· == ',') s).map trim := by
  cases split : splitOnP (· == ',') s with
  | nil => exact absurd split (splitOnP_ne_nil _ s)
  | cons first rest =>
    rw [splitOnP_cons_other (p := (· == ',')) sep split]
    simp [trim_cons_space h]

/-- A trailing non-separator lands at the end of the last piece. -/
theorem splitOnP_snoc {p : Char → Bool} {c : Char} (h : p c = false) (s : Str) :
    ∃ init last, splitOnP p s = init ++ [last] ∧ splitOnP p (s ++ [c]) = init ++ [last ++ [c]] := by
  induction s with
  | nil => exact ⟨[], [], rfl, by simp [splitOnP, h]⟩
  | cons d ds ih =>
    obtain ⟨init, last, e₁, e₂⟩ := ih
    by_cases hd : p d = true
    · refine ⟨[] :: init, last, ?_, ?_⟩
      · rw [splitOnP_cons_sep hd, e₁]; rfl
      · rw [List.cons_append, splitOnP_cons_sep hd, e₂]; rfl
    · have hd' : p d = false := by simpa using hd
      cases init with
      | nil =>
        refine ⟨[], d :: last, ?_, ?_⟩
        · exact splitOnP_cons_other hd' e₁
        · rw [List.cons_append]
          exact splitOnP_cons_other hd' e₂
      | cons f r =>
        refine ⟨(d :: f) :: r, last, ?_, ?_⟩
        · exact splitOnP_cons_other hd' e₁
        · rw [List.cons_append]
          exact splitOnP_cons_other hd' e₂

theorem space_not_comma {c : Char} (h : isSpace c = true) : (c == ',') = false := by
  refine beq_false_of_ne fun e => ?_
  subst e
  exact absurd h (by decide)

theorem pieces_snoc_space {c : Char} (h : isSpace c = true) (s : Str) :
    (splitOnP (· == ',') (s ++ [c])).map trim = (splitOnP (· == ',') s).map trim := by
  obtain ⟨init, last, e₁, e₂⟩ := splitOnP_snoc (p := (· == ',')) (space_not_comma h) s
  rw [e₁, e₂]
  simp [trim_snoc_space h]

theorem pieces_trimStart (s : Str) :
    (splitOnP (· == ',') (trimStart s)).map trim = (splitOnP (· == ',') s).map trim := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    by_cases h : isSpace c = true
    · rw [pieces_cons_space h (space_not_comma h), ← ih, trimStart,
        List.dropWhile_cons_of_pos h]
      rfl
    · rw [trimStart, List.dropWhile_cons_of_neg h]

theorem pieces_trimEnd (s : Str) :
    (splitOnP (· == ',') (trimStart s.reverse).reverse).map trim =
      (splitOnP (· == ',') s).map trim := by
  have h : ∀ t : Str, (splitOnP (· == ',') (trimStart t).reverse).map trim =
      (splitOnP (· == ',') t.reverse).map trim := by
    intro t
    induction t with
    | nil => rfl
    | cons c cs ih =>
      by_cases h : isSpace c = true
      · rw [trimStart, List.dropWhile_cons_of_pos h, List.reverse_cons, pieces_snoc_space h]
        exact ih
      · rw [trimStart, List.dropWhile_cons_of_neg h]
  rw [h, List.reverse_reverse]

theorem pieces_trim (s : Str) :
    (splitOnP (· == ',') (trim s)).map trim = (splitOnP (· == ',') s).map trim := by
  rw [trim, pieces_trimEnd, pieces_trimStart]

end Trimmed

section Clauses

theorem parseClause_trim (part : Str) : parseClause (trim part) = parseClause part := by
  simp only [parseClause, trim_trim]

theorem clauses_of_recognised {r : Str} (h : recognised r = true) :
    ∃ cs, clauses r = some cs := by
  refine mapM_isSome fun part mem => ?_
  have trimmed : trim part ∈ (splitOnP (· == ',') r).map trim := by
    rw [← pieces_trim]
    exact List.mem_map_of_mem mem
  obtain ⟨original, inR, same⟩ := List.mem_map.mp trimmed
  rw [← parseClause_trim, ← same, parseClause_trim]
  exact List.all_eq_true.mp h original inR

theorem admits_iff (v : Str) (clause : Clause) : admits v clause = true ↔ InClause v clause := by
  cases clause <;>
    simp [admits, InClause, Option.any_eq_true]

end Clauses

theorem rubygemsDenotation : Deps.Spec.rubygemsDenotation := by
  intro r accepted
  obtain ⟨cs, parsed⟩ := clauses_of_recognised accepted.1
  refine ⟨cs, parsed, fun v => ?_⟩
  intro denoted
  have all : cs.all (admits v) = true ↔ denoted := by
    simp [denoted, List.all_eq_true, admits_iff]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simpa only [satisfies, parsed, Option.any_some] using all
  · simpa only [compiledMatches, parsed, Option.map_some, Option.some.injEq] using all
  · simp [compiledMatches, parsed]
  · simpa only [alreadyResolvesTo, compiledMatches, parsed, Option.map_some, beq_iff_eq,
      Option.some.injEq] using all
  · simpa only [upToDate, satisfies, parsed, Option.any_some] using all

section Exclusion

/-- A recognised constraint is a `!=` one exactly when its text starts with `!=`. -/
theorem parseClause_ne {part : Str} {clause : Clause} (h : parseClause part = some clause) :
    (['!', '='].isPrefixOf (trim part) = true ↔ ∃ b, clause = .ne b) ∧
      (∀ b, clause = .ne b → b = trim ((trim part).drop 2)) := by
  simp only [parseClause] at h
  generalize trim part = text at h ⊢
  have split := List.takeWhile_append_dropWhile (p := isOperatorChar) (l := text)
  generalize ho : text.takeWhile isOperatorChar = operator at h split
  generalize text.dropWhile isOperatorChar = operand at h split
  subst split
  split at h
  · cases h
  have ofPrefix : ['!', '='].isPrefixOf (operator ++ operand) = true →
      ∃ more, operator = '!' :: '=' :: more := by
    intro pre
    rw [List.isPrefixOf_iff_prefix] at pre
    obtain ⟨t, e⟩ := pre
    have bang : isOperatorChar '!' = true := by decide
    have equals : isOperatorChar '=' = true := by decide
    rw [← e] at ho
    simp only [List.cons_append, List.nil_append, List.takeWhile_cons_of_pos bang,
      List.takeWhile_cons_of_pos equals] at ho
    exact ⟨_, ho.symm⟩
  have other : ∀ (op : Str), operator = op → (∀ more, op ≠ '!' :: '=' :: more) →
      ['!', '='].isPrefixOf (operator ++ operand) = false := by
    intro op same no
    cases pre : ['!', '='].isPrefixOf (operator ++ operand) with
    | false => rfl
    | true =>
      obtain ⟨more, e⟩ := ofPrefix pre
      exact absurd (same.symm.trans e) (no more)
  split at h
  · rename_i eq
    cases h
    have : ['!', '='].isPrefixOf (operator ++ operand) = false := by
      simp only [Bool.or_eq_true, beq_iff_eq] at eq
      rcases eq with eq | eq
      · exact other _ eq (by simp)
      · exact other _ eq (by simp)
    simp [this]
  split at h
  · rename_i isNe
    cases h
    rw [beq_iff_eq] at isNe
    subst isNe
    exact ⟨by simp, fun b e => by cases e; rfl⟩
  split at h
  · rename_i eq
    cases h
    simp [other _ (beq_iff_eq.mp eq) (by simp)]
  split at h
  · rename_i eq
    cases h
    simp [other _ (beq_iff_eq.mp eq) (by simp)]
  split at h
  · rename_i eq
    cases h
    simp [other _ (beq_iff_eq.mp eq) (by simp)]
  split at h
  · rename_i eq
    cases h
    simp [other _ (beq_iff_eq.mp eq) (by simp)]
  split at h
  · rename_i eq
    cases h
    simp [other _ (beq_iff_eq.mp eq) (by simp)]
  · cases h

end Exclusion

theorem rubygemsExclusion : Deps.Spec.rubygemsExclusion := by
  intro r accepted
  obtain ⟨cs, parsed⟩ := clauses_of_recognised accepted.1
  refine ⟨cs, parsed, fun v => ?_⟩
  obtain ⟨back, forth⟩ := mapM_mem parsed
  have iff : explicitlyExcluded v r = true ↔
      ∃ bound, Clause.ne bound ∈ cs ∧ compareVersions v bound = .eq := by
    simp only [explicitlyExcluded, List.any_eq_true, Bool.and_eq_true, beq_iff_eq]
    constructor
    · rintro ⟨part, mem, pre, same⟩
      obtain ⟨clause, inCs, parse⟩ := forth part mem
      obtain ⟨kind, bound⟩ := parseClause_ne parse
      obtain ⟨b, rfl⟩ := kind.mp pre
      rw [← bound b rfl] at same
      exact ⟨b, inCs, same⟩
    · rintro ⟨b, inCs, same⟩
      obtain ⟨part, mem, parse⟩ := back _ inCs
      obtain ⟨kind, bound⟩ := parseClause_ne parse
      refine ⟨part, mem, kind.mpr ⟨b, rfl⟩, ?_⟩
      rw [← bound b rfl]
      exact same
  refine ⟨iff, fun excluded => ?_⟩
  obtain ⟨b, inCs, same⟩ := iff.mp excluded
  simp only [satisfies, parsed, Option.any_some]
  rw [List.all_eq_false]
  exact ⟨_, inCs, by simp [admits, same]⟩

section Documented

/-- A valid operand starts with a digit and holds only letters, digits, `.` and `-`. -/
theorem valid_shape {a : Str} (h : IsOperand a) :
    (∃ d t, a = d :: t ∧ d.isDigit = true) ∧ ∀ c ∈ a, plainChar c = true := by
  obtain ⟨valid, trimmed⟩ := h
  simp only [isValidVersion, trimmed, Bool.and_eq_true] at valid
  obtain ⟨headOk, tailOk⟩ := valid
  have whole := List.takeWhile_append_dropWhile (p := (· != '-')) (l := a)
  split at headOk
  case h_2 => exact absurd headOk Bool.false_ne_true
  rename_i first rest split
  simp only [Bool.and_eq_true, List.all_eq_true] at headOk
  obtain ⟨numeric, others⟩ := headOk
  have digits : first ≠ [] ∧ ∀ c ∈ first, c.isDigit = true := by
    simpa [isNumeric] using numeric
  have alnum : ∀ c : Char, c.isAlphanum = true → plainChar c = true := fun c h => by
    simp [plainChar, h]
  have headPlain : ∀ c ∈ a.takeWhile (· != '-'), plainChar c = true := by
    intro c hc
    rcases mem_splitOnP (p := (· == '.')) hc with dot | ⟨piece, mem, inPiece⟩
    · obtain rfl := beq_iff_eq.mp dot
      decide
    · rw [split] at mem
      rcases List.mem_cons.mp mem with rfl | mem
      · exact alnum c (alnum_of_digit (digits.2 c inPiece))
      · have := others piece mem
        exact alnum c (this.2 c inPiece)
  refine ⟨?_, ?_⟩
  · cases first with
    | nil => exact absurd rfl digits.1
    | cons d t =>
      obtain ⟨s', e⟩ := splitOnP_first_piece split
      rw [e, List.cons_append] at whole
      exact ⟨d, _, whole.symm, digits.2 d (List.mem_cons_self ..)⟩
  · intro c hc
    rw [← whole] at hc
    rcases List.mem_append.mp hc with inHead | inTail
    · exact headPlain c inHead
    · cases tail : a.dropWhile (· != '-') with
      | nil => rw [tail] at inTail; simp at inTail
      | cons dash more =>
        rw [tail] at inTail tailOk
        have isDash : dash = '-' := by
          have := List.head?_dropWhile_not (· != '-') a
          rw [tail] at this
          simpa using this
        rcases List.mem_cons.mp inTail with rfl | inMore
        · simp [plainChar, isDash]
        · rcases mem_splitOnP (p := (· == '.')) inMore with dot | ⟨piece, mem, inPiece⟩
          · obtain rfl := beq_iff_eq.mp dot
            decide
          · have := List.all_eq_true.mp tailOk piece mem
            simp only [Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, beq_iff_eq] at this
            rcases this.2 c inPiece with h | rfl
            · exact alnum c h
            · decide

theorem operand_last {a : Str} (h : IsOperand a) :
    ∃ x, a.getLast? = some x ∧ isSpace x = false := by
  obtain ⟨⟨d, t, shape, _⟩, plain⟩ := valid_shape h
  have nonempty : a ≠ [] := by simp [shape]
  exact ⟨a.getLast nonempty, List.getLast?_eq_some_getLast nonempty,
    plainChar_not_space (plain _ (List.getLast_mem nonempty))⟩

theorem operand_no_comma {a : Str} (h : IsOperand a) : ∀ c ∈ a, (c == ',') = false :=
  fun c hc => beq_false_of_ne (plainChar_ne ((valid_shape h).2 c hc) (by decide))

/-- The clause an operator builds, as `parse_clause` chooses it. -/
def classify (operator bound : Str) : Option Clause :=
  if operator == [] || operator == ['='] then some (.eq bound)
  else if operator == ['!', '='] then some (.ne bound)
  else if operator == ['>'] then some (.gt bound)
  else if operator == ['<'] then some (.lt bound)
  else if operator == ['>', '='] then some (.ge bound)
  else if operator == ['<', '='] then some (.le bound)
  else if operator == ['~', '>'] then some (.pessimistic bound)
  else none

theorem parseClause_eq (part : Str) :
    parseClause part =
      if !isValidVersion ((trim part).dropWhile isOperatorChar) then none
      else classify ((trim part).takeWhile isOperatorChar)
        (trim ((trim part).dropWhile isOperatorChar)) :=
  rfl

theorem operand_valid_spaced {a : Str} (h : IsOperand a) :
    isValidVersion (' ' :: a) = true ∧ trim (' ' :: a) = a := by
  have same : trim (' ' :: a) = a := by
    rw [trim_cons_space (by decide)]
    exact h.2
  refine ⟨?_, same⟩
  have := h.1
  simp only [isValidVersion, h.2] at this
  simpa only [isValidVersion, same] using this

theorem parseClause_bare {a : Str} (h : IsOperand a) : parseClause a = some (.eq a) := by
  obtain ⟨⟨d, t, shape, digit⟩, _⟩ := valid_shape h
  have notOp : isOperatorChar d = false := by
    have ne : ∀ x : Char, x.isDigit = false → (d == x) = false := fun x hx =>
      beq_false_of_ne (digit_ne digit hx)
    simp [isOperatorChar, ne '<' (by decide), ne '>' (by decide), ne '=' (by decide),
      ne '~' (by decide), ne '^' (by decide), ne '!' (by decide)]
  have keep : a.dropWhile isOperatorChar = a := by
    rw [shape, List.dropWhile_cons_of_neg (by simp [notOp])]
  have none_ : a.takeWhile isOperatorChar = [] := by
    rw [shape, List.takeWhile_cons_of_neg (by simp [notOp])]
  rw [parseClause_eq, h.2, keep, none_, h.1, h.2]
  rfl

theorem trim_spaced {op a : Str} {o : Char} {os : Str} (shape : op = o :: os)
    (solid : isSpace o = false) (h : IsOperand a) : trim (op ++ ' ' :: a) = op ++ ' ' :: a := by
  obtain ⟨x, last, space⟩ := operand_last h
  refine trim_eq_self (fun c hc => ?_) (fun c hc => ?_)
  · rw [shape] at hc
    cases hc
    exact solid
  · rw [List.getLast?_append, List.getLast?_cons, last] at hc
    cases hc
    exact space

theorem parseClause_spaced {op a : Str} (ops : ∀ c ∈ op, isOperatorChar c = true) {o : Char}
    {os : Str} (shape : op = o :: os) (solid : isSpace o = false) (h : IsOperand a) :
    parseClause (op ++ ' ' :: a) = classify op a := by
  have space : isOperatorChar ' ' = false := by decide
  have take : (op ++ ' ' :: a).takeWhile isOperatorChar = op := by
    rw [List.takeWhile_append_of_pos ops, List.takeWhile_cons_of_neg (by simp [space]),
      List.append_nil]
  have drop : (op ++ ' ' :: a).dropWhile isOperatorChar = ' ' :: a := by
    rw [List.dropWhile_append_of_pos ops, List.dropWhile_cons_of_neg (by simp [space])]
  have valid := operand_valid_spaced h
  rw [parseClause_eq, trim_spaced shape solid h, take, drop, valid.1, valid.2]
  rfl

/-- A requirement without commas that is one recognised clause means that clause. -/
theorem satisfies_single {r : Str} {clause : Clause} (trimmed : trim r = r)
    (one : ∀ c ∈ r, (c == ',') = false) (parse : parseClause r = some clause) (v : Str) :
    satisfies v r = admits v clause := by
  have : clauses r = some [clause] := by
    simp [clauses, trimmed, splitOnP_none one, List.mapM_cons, parse]
  simp [satisfies, this]

theorem satisfies_spaced {op a : Str} {o : Char} {os : Str} (shape : op = o :: os)
    (ops : ∀ c ∈ op, isOperatorChar c = true) (solid : isSpace o = false)
    (plain : ∀ c ∈ op, (c == ',') = false) (h : IsOperand a) {clause : Clause}
    (kind : classify op a = some clause) (v : Str) :
    satisfies v (op ++ ' ' :: a) = admits v clause := by
  refine satisfies_single (trim_spaced shape solid h) (fun c hc => ?_)
    ((parseClause_spaced ops shape solid h).trans kind) v
  rcases List.mem_append.mp hc with inOp | inRest
  · exact plain c inOp
  · rcases List.mem_cons.mp inRest with rfl | inA
    · decide
    · exact operand_no_comma h c inA

theorem satisfies_bare_operand {a : Str} (h : IsOperand a) (v : Str) :
    satisfies v a = admits v (.eq a) :=
  satisfies_single h.2 (operand_no_comma h) (parseClause_bare h) v

theorem satisfies_both {a b : Str} (ha : IsOperand a) (hb : IsOperand b) (v : Str) :
    satisfies v (['>', '=', ' '] ++ a ++ [',', ' ', '<', ' '] ++ b) =
      (admits v (.ge a) && admits v (.lt b)) := by
  have shape : ['>', '=', ' '] ++ a ++ [',', ' ', '<', ' '] ++ b =
      (['>', '='] ++ ' ' :: a) ++ ',' :: ' ' :: (['<'] ++ ' ' :: b) := by simp
  have trimmed : trim ((['>', '='] ++ ' ' :: a) ++ ',' :: ' ' :: (['<'] ++ ' ' :: b)) =
      (['>', '='] ++ ' ' :: a) ++ ',' :: ' ' :: (['<'] ++ ' ' :: b) := by
    obtain ⟨x, last, space⟩ := operand_last hb
    refine trim_eq_self (fun c hc => ?_) (fun c hc => ?_)
    · cases hc
      decide
    · simp [List.getLast?_append, List.getLast?_cons, last] at hc
      subst hc
      exact space
  have left : ∀ c ∈ ['>', '='] ++ ' ' :: a, (c == ',') = false := by
    intro c hc
    simp only [List.cons_append, List.nil_append, List.mem_cons] at hc
    rcases hc with rfl | rfl | rfl | hc
    · decide
    · decide
    · decide
    · exact operand_no_comma ha c hc
  have right : ∀ c ∈ ' ' :: (['<'] ++ ' ' :: b), (c == ',') = false := by
    intro c hc
    simp only [List.cons_append, List.nil_append, List.mem_cons] at hc
    rcases hc with rfl | rfl | rfl | hc
    · decide
    · decide
    · decide
    · exact operand_no_comma hb c hc
  have first : parseClause (['>', '='] ++ ' ' :: a) = some (.ge a) :=
    parseClause_spaced (by decide) rfl (by decide) ha
  have second : parseClause (' ' :: (['<'] ++ ' ' :: b)) = some (.lt b) := by
    rw [← parseClause_trim, trim_cons_space (by decide), parseClause_trim]
    exact parseClause_spaced (by decide) rfl (by decide) hb
  have both : clauses ((['>', '='] ++ ' ' :: a) ++ ',' :: ' ' :: (['<'] ++ ' ' :: b)) =
      some [.ge a, .lt b] := by
    rw [clauses, trimmed, splitOnP_first left rfl, splitOnP_none right]
    simp only [List.mapM_cons, List.mapM_nil, first, second]
    rfl
  rw [shape, satisfies, both]
  simp [Bool.and_comm]

end Documented

theorem rubygemsDocumentedOperators : Deps.Spec.rubygemsDocumentedOperators := by
  intro v a b ha hb cmp
  have spaced : ∀ (op : Str) (o : Char) (os : Str) (clause : Clause), op = o :: os →
      (∀ c ∈ op, isOperatorChar c = true) → isSpace o = false →
      (∀ c ∈ op, (c == ',') = false) → classify op a = some clause →
      ∀ meaning, (admits v clause = true ↔ meaning) → Means v (op ++ ' ' :: a) meaning := by
    intro op o os clause shape ops solid plain kind meaning iff _
    rw [satisfies_spaced shape ops solid plain ha kind]
    exact iff
  refine ⟨fun _ => ?_, ?_, ?_, ?_, ?_, ?_, ?_, fun _ => ?_⟩
  · rw [satisfies_bare_operand ha]
    exact admits_iff v _
  · exact spaced ['='] _ _ (.eq a) rfl (by decide) (by decide) (by decide) rfl _ (admits_iff v _)
  · exact spaced ['!', '='] _ _ (.ne a) rfl (by decide) (by decide) (by decide) rfl _
      (admits_iff v _)
  · exact spaced ['>'] _ _ (.gt a) rfl (by decide) (by decide) (by decide) rfl _ (admits_iff v _)
  · exact spaced ['<'] _ _ (.lt a) rfl (by decide) (by decide) (by decide) rfl _ (admits_iff v _)
  · exact spaced ['>', '='] _ _ (.ge a) rfl (by decide) (by decide) (by decide) rfl _
      (admits_iff v _)
  · exact spaced ['<', '='] _ _ (.le a) rfl (by decide) (by decide) (by decide) rfl _
      (admits_iff v _)
  · rw [satisfies_both ha hb, Bool.and_eq_true, admits_iff, admits_iff]
    exact Iff.rfl

section Pessimistic

/-- The value of a little-endian digit string. -/
def valueReversed : Str → Nat
  | [] => 0
  | c :: cs => (c.toNat - '0'.toNat) + 10 * valueReversed cs

theorem natOf_reverse (s : Str) : natOf s.reverse = valueReversed s := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    have snoc : natOf (cs.reverse ++ [c]) = 10 * natOf cs.reverse + (c.toNat - '0'.toNat) := by
      simp [natOf, List.foldl_append]
    rw [List.reverse_cons, snoc, ih, valueReversed]
    omega

theorem incrementReversed_spec {s : Str} (h : ∀ c ∈ s, c.isDigit = true) :
    valueReversed (incrementReversed s) = valueReversed s + 1 ∧
      (∀ c ∈ incrementReversed s, c.isDigit = true) ∧ incrementReversed s ≠ [] := by
  induction s with
  | nil => exact ⟨by decide, by decide, by decide⟩
  | cons c cs ih =>
    have hc := h c (List.mem_cons_self ..)
    have hcs := fun x hx => h x (List.mem_cons_of_mem _ hx)
    obtain ⟨value, digits, _⟩ := ih hcs
    by_cases nine : c = '9'
    · subst nine
      have step : incrementReversed ('9' :: cs) = '0' :: incrementReversed cs := by
        simp [incrementReversed]
      rw [step]
      refine ⟨?_, fun x hx => ?_, by simp⟩
      · have n9 : ('9' : Char).toNat - '0'.toNat = 9 := by decide
        have n0 : ('0' : Char).toNat - '0'.toNat = 0 := by decide
        simp only [valueReversed, value, n9, n0]
        omega
      · rcases List.mem_cons.mp hx with rfl | hx
        · decide
        · exact digits x hx
    · have step : incrementReversed (c :: cs) = Char.ofNat (c.toNat + 1) :: cs := by
        simp [incrementReversed, nine]
      have bounds := digit_bounds hc
      have low : c.toNat ≠ 57 := fun e =>
        nine (Char.toNat_inj.mp (e.trans (by decide)))
      have next : (Char.ofNat (c.toNat + 1)).isDigit = true ∧
          (Char.ofNat (c.toNat + 1)).toNat = c.toNat + 1 := by
        have cases : c.toNat = 48 ∨ c.toNat = 49 ∨ c.toNat = 50 ∨ c.toNat = 51 ∨
            c.toNat = 52 ∨ c.toNat = 53 ∨ c.toNat = 54 ∨ c.toNat = 55 ∨ c.toNat = 56 := by
          omega
        rcases cases with e | e | e | e | e | e | e | e | e <;> rw [e] <;> decide
      rw [step]
      refine ⟨?_, fun x hx => ?_, by simp⟩
      · have zero : ('0' : Char).toNat = 48 := by decide
        simp only [valueReversed, next.2, zero]
        omega
      · rcases List.mem_cons.mp hx with rfl | hx
        · exact next.1
        · exact hcs x hx

theorem increment_spec {s : Str} (h : isNumeric s = true) :
    natOf (increment s) = natOf s + 1 ∧ isNumeric (increment s) = true := by
  obtain ⟨_, digits⟩ := numeric_mem h
  obtain ⟨value, after, nonempty⟩ :=
    incrementReversed_spec (s := s.reverse) (by simpa using digits)
  refine ⟨?_, ?_⟩
  · rw [increment, natOf_reverse, value, ← natOf_reverse, List.reverse_reverse]
  · simp only [isNumeric, increment, Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff,
      ne_eq, List.reverse_eq_nil_iff, List.all_eq_true, List.mem_reverse]
    exact ⟨nonempty, after⟩

theorem runs_cons_digit {c : Char} (h : c.isDigit = true) (s : Str) :
    runs (c :: s) =
      match (runs s).2, (runs s).1 with
      | true, .num r :: tail => (.num (c :: r) :: tail, true)
      | _, _ => (.num [c] :: (runs s).1, true) := by
  simp only [runs, h, ite_true]
  rfl

/-- Digits in front of text that does not continue them form one token. -/
theorem runs_digits {a rest : Str} (ha : isNumeric a = true) (apart : (runs rest).2 = false) :
    runs (a ++ rest) = (.num a :: (runs rest).1, true) := by
  obtain ⟨nonempty, digits⟩ := numeric_mem ha
  induction a with
  | nil => exact absurd rfl nonempty
  | cons c cs ih =>
    have hc := digits c (List.mem_cons_self ..)
    rw [List.cons_append, runs_cons_digit hc]
    cases cs with
    | nil => simp [apart]
    | cons d ds =>
      have numeric : isNumeric (d :: ds) = true := by
        have := fun x hx => digits x (List.mem_cons_of_mem c hx)
        simpa [isNumeric] using this
      rw [ih numeric (by simp) fun x hx => digits x (List.mem_cons_of_mem _ hx)]

theorem runs_dot (s : Str) : runs ('.' :: s) = ((runs s).1, false) := by
  have digit : ('.' : Char).isDigit = false := by decide
  have alpha : ('.' : Char).isAlpha = false := by decide
  simp [runs, digit, alpha]

theorem expand_of_no_dash {s : Str} (h : ∀ c ∈ s, c ≠ '-') : expand s = s := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    have hc : (c == '-') = false := beq_false_of_ne (h c (List.mem_cons_self ..))
    simp [expand, hc, ih fun x hx => h x (List.mem_cons_of_mem _ hx)]

/-- A version made of digit runs: `a`, `a.b`, `a.b.c`. -/
def dotted : Str → List Str → Str
  | first, [] => first
  | first, next :: more => first ++ '.' :: dotted next more

theorem dotted_chars {first : Str} {more : List Str}
    (h : ∀ s ∈ first :: more, isNumeric s = true) :
    ∀ c ∈ dotted first more, c.isDigit = true ∨ c = '.' := by
  induction more generalizing first with
  | nil =>
    exact fun c hc => .inl ((numeric_mem (h first (List.mem_cons_self ..))).2 c hc)
  | cons next more ih =>
    intro c hc
    rcases List.mem_append.mp hc with inFirst | inRest
    · exact .inl ((numeric_mem (h first (List.mem_cons_self ..))).2 c inFirst)
    · rcases List.mem_cons.mp inRest with rfl | inDotted
      · exact .inr rfl
      · exact ih (fun s hs => h s (List.mem_cons_of_mem _ hs)) c inDotted

theorem runs_dotted {first : Str} {more : List Str}
    (h : ∀ s ∈ first :: more, isNumeric s = true) :
    runs (dotted first more) = ((first :: more).map Token.num, true) := by
  induction more generalizing first with
  | nil =>
    have := runs_digits (rest := []) (h first (List.mem_cons_self ..)) rfl
    simpa [dotted, runs] using this
  | cons next more ih =>
    have tail := ih fun s hs => h s (List.mem_cons_of_mem _ hs)
    have dot : runs ('.' :: dotted next more) = ((next :: more).map Token.num, false) := by
      rw [runs_dot, tail]
    rw [dotted, runs_digits (h first (List.mem_cons_self ..)) (by rw [dot]), dot]
    rfl

theorem tokenize_dotted {first : Str} {more : List Str}
    (h : ∀ s ∈ first :: more, isNumeric s = true) :
    tokenize (dotted first more) = (first :: more).map Token.num := by
  have noDash : ∀ c ∈ dotted first more, c ≠ '-' := by
    intro c hc
    rcases dotted_chars h c hc with d | rfl
    · exact digit_ne d (by decide)
    · decide
  rw [tokenize, expand_of_no_dash noDash, runs_dotted h]

theorem releaseTokens_dotted {first : Str} {more : List Str}
    (h : ∀ s ∈ first :: more, isNumeric s = true) :
    releaseTokens (dotted first more) = (first :: more).map Token.num := by
  rw [releaseTokens, tokenize_dotted h]
  have : ∀ l : List Str, (l.map Token.num).takeWhile
      (fun t => match t with | .num _ => true | .alpha _ => false) = l.map Token.num := by
    intro l
    induction l with
    | nil => rfl
    | cons x xs ih => simp [ih]
  exact this _

/-- Trailing padding after a digit that is not zero is left alone. -/
theorem strip_digits {p z : Str} {d : Char} (hd : d.isDigit = true) (nonzero : d ≠ '0')
    (hz : ∀ c ∈ z, c.isDigit = true) :
    stripTrailingPadding (p ++ d :: z) = p ++ d :: z := by
  have notPad : isPadding d = false := by
    have dot : (d == '.') = false := beq_false_of_ne (digit_ne hd (by decide))
    simp [isPadding, dot, nonzero]
  have run : ((p ++ d :: z).reverse.takeWhile isPadding).length ≤ z.length := by
    have shape : (p ++ d :: z).reverse = z.reverse ++ d :: p.reverse := by simp
    rw [shape, List.takeWhile_append]
    split
    · rw [List.takeWhile_cons_of_neg (by simp [notPad])]
      simp
    · have := (List.takeWhile_prefix (l := z.reverse) isPadding).length_le
      simpa using this
  have no : (List.range (p ++ d :: z).length).find? (fun i =>
      decide (max ((p ++ d :: z).length -
          ((p ++ d :: z).reverse.takeWhile isPadding).length) 1 ≤ i) &&
        ((p ++ d :: z)[i - 1]?).any fun q => q.isAlpha || q == '.') = none := by
    rw [List.find?_eq_none]
    intro i _ hit
    simp only [Bool.and_eq_true, decide_eq_true_eq, Option.any_eq_true] at hit
    obtain ⟨bound, q, at_, kind⟩ := hit
    have past : p.length ≤ i - 1 := by
      have len : (p ++ d :: z).length = p.length + (z.length + 1) := by simp
      omega
    rw [List.getElem?_append_right past] at at_
    have digit : q.isDigit = true := by
      rcases List.mem_cons.mp (List.mem_of_getElem? at_) with rfl | inZ
      · exact hd
      · exact hz q inZ
    have alpha : q.isAlpha = false := digit_not_alpha digit
    have dot : (q == '.') = false := beq_false_of_ne (digit_ne digit (by decide))
    rw [alpha, dot] at kind
    exact Bool.false_ne_true kind
  unfold stripTrailingPadding
  simp only [no]

theorem exists_nonzero {s : Str} (h : ∀ c ∈ s, c.isDigit = true) (value : natOf s ≠ 0) :
    ∃ p d z, s = p ++ d :: z ∧ d.isDigit = true ∧ d ≠ '0' ∧ ∀ c ∈ z, c.isDigit = true := by
  by_cases all : ∀ c ∈ s, c = '0'
  · refine absurd ?_ value
    have zero : ∀ l : Str, (∀ c ∈ l, c = '0') → valueReversed l = 0 := by
      intro l
      induction l with
      | nil => simp [valueReversed]
      | cons c cs ih =>
        intro hl
        have n0 : ('0' : Char).toNat - '0'.toNat = 0 := by decide
        rw [valueReversed, hl c (List.mem_cons_self ..), n0,
          ih fun x hx => hl x (List.mem_cons_of_mem _ hx)]
    have := zero s.reverse (by simpa using all)
    rwa [← natOf_reverse, List.reverse_reverse] at this
  · obtain ⟨d, nonzero⟩ := Classical.not_forall.mp all
    obtain ⟨mem, ne⟩ := Classical.not_imp.mp nonzero
    obtain ⟨p, z, e⟩ := List.append_of_mem mem
    exact ⟨p, d, z, e, h d mem, ne, fun c hc => h c (by simp [e, hc])⟩

theorem segments_plain {s : Str} (chars : ∀ c ∈ s, c.isDigit = true ∨ c = '.')
    (keeps : stripTrailingPadding s = s) : segments s = tokenize s := by
  have noDash : ∀ c ∈ s, c ≠ '-' := by
    intro c hc
    rcases chars c hc with d | rfl
    · exact digit_ne d (by decide)
    · decide
  have trimmed : trim s = s := trim_of_no_space fun c hc => by
    rcases chars c hc with d | rfl
    · exact digit_not_space d
    · decide
  have noAlpha : s.any Char.isAlpha = false := by
    rw [List.any_eq_false]
    intro c hc h
    rcases chars c hc with d | rfl
    · rw [digit_not_alpha d] at h
      exact Bool.false_ne_true h
    · exact absurd h (by decide)
  simp only [segments, canonicalize, trimmed, expand_of_no_dash noDash, keeps, noAlpha,
    Bool.false_eq_true, ite_false]

theorem segments_number {s : Str} (h : isNumeric s = true) : segments s = [.num s] := by
  have all : ∀ x ∈ [s], isNumeric x = true := by simpa using h
  have chars : ∀ c ∈ s, c.isDigit = true ∨ c = '.' := dotted_chars (more := []) all
  have keeps : stripTrailingPadding s = s := by
    -- Digits alone hold no `.` or letter before which to cut.
    unfold stripTrailingPadding
    have no : (List.range s.length).find? (fun i =>
        decide (max (s.length - (s.reverse.takeWhile isPadding).length) 1 ≤ i) &&
          (s[i - 1]?).any fun q => q.isAlpha || q == '.') = none := by
      rw [List.find?_eq_none]
      intro i _ hit
      simp only [Bool.and_eq_true, Option.any_eq_true] at hit
      obtain ⟨_, q, at_, kind⟩ := hit
      have digit := (numeric_mem h).2 q (List.mem_of_getElem? at_)
      have dot : (q == '.') = false := beq_false_of_ne (digit_ne digit (by decide))
      rw [dot, Bool.or_false, digit_not_alpha digit] at kind
      exact Bool.false_ne_true kind
    simp only [no]
  rw [segments_plain chars keeps]
  exact tokenize_dotted (more := []) all

theorem segments_two {a s : Str} (ha : isNumeric a = true) (hs : isNumeric s = true)
    (value : natOf s ≠ 0) : segments (a ++ '.' :: s) = [.num a, .num s] := by
  have all : ∀ x ∈ [a, s], isNumeric x = true := by simp [ha, hs]
  have chars : ∀ c ∈ a ++ '.' :: s, c.isDigit = true ∨ c = '.' :=
    dotted_chars (first := a) (more := [s]) all
  have keeps : stripTrailingPadding (a ++ '.' :: s) = a ++ '.' :: s := by
    obtain ⟨p, d, z, e, digit, nonzero, hz⟩ := exists_nonzero (numeric_mem hs).2 value
    have shape : a ++ '.' :: s = (a ++ '.' :: p) ++ d :: z := by simp [e]
    rw [shape]
    exact strip_digits digit nonzero hz
  rw [segments_plain chars keeps]
  exact tokenize_dotted (first := a) (more := [s]) all

/-- Replacing the last token by an equivalent one changes nothing. -/
theorem padCmp_last {s t : Token} {d : Token} (same : ∀ y, cmpToken y s = cmpToken y t)
    (front x : List Token) :
    padCmp cmpToken d x (front ++ [s]) = padCmp cmpToken d x (front ++ [t]) := by
  induction front generalizing x with
  | nil =>
    cases x with
    | nil => simp [padCmp, padLeft, same]
    | cons y ys => simp [padCmp, same]
  | cons f front ih =>
    have left : ∀ l : List Token,
        padLeft cmpToken d (l ++ [s]) = padLeft cmpToken d (l ++ [t]) := by
      intro l
      induction l with
      | nil => simp [padLeft, same]
      | cons g l ih => simp [padLeft, ih]
    cases x with
    | nil => simp only [padCmp, List.cons_append, padLeft, left]
    | cons y ys => simp only [padCmp, List.cons_append, ih]

theorem same_value {s t : Str} (h : natOf s = natOf t) :
    ∀ y, cmpToken y (.num s) = cmpToken y (.num t) := by
  intro y
  cases y <;> simp [cmpToken, h]

/-- The `~>` clause on `floor` means "from `floor`, release below `n`" once `bump` yields a
version that compares like `n`. -/
theorem satisfies_arrow {v floor ceiling n : Str} (operand : IsOperand floor)
    (bumped : bump floor = some ceiling)
    (same : ∀ x, compareVersions x ceiling = compareVersions x n) :
    Means v (['~', '>', ' '] ++ floor) (InPessimistic v floor n) := by
  intro _
  have shape : ['~', '>', ' '] ++ floor = ['~', '>'] ++ ' ' :: floor := rfl
  rw [shape, satisfies_spaced rfl (by decide) (by decide) (by decide) operand
    (clause := .pessimistic floor) rfl, admits_iff]
  simp only [InClause, InPessimistic, releaseOf, bumped, Option.some.injEq, exists_eq_left', same]

theorem operand_dotted {first : Str} {more : List Str}
    (h : ∀ s ∈ first :: more, isNumeric s = true) :
    IsOperand (dotted first more) := by
  have chars := dotted_chars h
  have trimmed : trim (dotted first more) = dotted first more := trim_of_no_space fun c hc => by
    rcases chars c hc with d | rfl
    · exact digit_not_space d
    · decide
  have noDash : ∀ c ∈ dotted first more, (c != '-') = true := by
    intro c hc
    rcases chars c hc with d | rfl
    · exact bne_iff_ne.mpr (digit_ne d (by decide))
    · decide
  have head : (dotted first more).takeWhile (· != '-') = dotted first more := by
    have := List.takeWhile_append_of_pos (l₂ := []) noDash
    simpa using this
  have tail : (dotted first more).dropWhile (· != '-') = [] := by
    have := List.dropWhile_append_of_pos (l₂ := []) noDash
    simpa using this
  have free : ∀ s, isNumeric s = true → ∀ c ∈ s, (c == '.') = false := fun s hs c hc =>
    beq_false_of_ne (digit_ne ((numeric_mem hs).2 c hc) (by decide))
  have pieces : splitOnP (· == '.') (dotted first more) = first :: more := by
    clear head tail noDash trimmed chars
    induction more generalizing first with
    | nil => exact splitOnP_none (free _ (h _ (List.mem_cons_self ..)))
    | cons next more ih =>
      rw [dotted, splitOnP_first (free _ (h _ (List.mem_cons_self ..))) rfl,
        ih fun s hs => h s (List.mem_cons_of_mem _ hs)]
  have rest : more.all (fun s => !s.isEmpty && s.all Char.isAlphanum) = true := by
    rw [List.all_eq_true]
    intro s hs
    obtain ⟨nonempty, digits⟩ := numeric_mem (h s (List.mem_cons_of_mem _ hs))
    simp only [Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff, List.all_eq_true]
    exact ⟨nonempty, fun c hc => alnum_of_digit (digits c hc)⟩
  refine ⟨?_, trimmed⟩
  simp only [isValidVersion, trimmed, head, tail, pieces, h first (List.mem_cons_self ..), rest,
    Bool.and_self]

end Pessimistic

theorem rubygemsDocumentedPessimistic : Deps.Spec.rubygemsDocumentedPessimistic := by
  intro v a b c n ha hb hc hn arrow
  have number : ∀ {x : Str}, isNumeric x = true → natOf n = natOf x + 1 →
      natOf (increment x) = natOf n := fun hx h => by rw [(increment_spec hx).1, h]
  refine ⟨fun next => ?_, fun next => ?_⟩
  · have ceiling : ∀ x, compareVersions x (increment a) = compareVersions x n := by
      intro x
      rw [compareVersions, compareVersions, segments_number (increment_spec ha).2,
        segments_number hn]
      exact padCmp_last (same_value (number ha next)) [] _
    have one : ∀ s ∈ [a], isNumeric s = true := by simp [ha]
    have two : ∀ s ∈ [a, b], isNumeric s = true := by simp [ha, hb]
    have bumpOne : bump a = some (increment a) := by
      have release := releaseTokens_dotted (more := []) one
      simp only [dotted] at release
      simp [bump, release, join, List.intercalate, Token.text]
    have bumpTwo : bump (a ++ '.' :: b) = some (increment a) := by
      have release := releaseTokens_dotted (more := [b]) two
      simp only [dotted] at release
      simp [bump, release, join, List.intercalate, Token.text]
    refine ⟨satisfies_arrow (operand_dotted (more := []) one) bumpOne ceiling, ?_⟩
    have := satisfies_arrow (v := v) (operand_dotted (more := [b]) two) bumpTwo ceiling
    simpa only [dotted, arrow, List.append_assoc] using this
  · have three : ∀ s ∈ [a, b, c], isNumeric s = true := by simp [ha, hb, hc]
    have bumped : bump (a ++ '.' :: (b ++ '.' :: c)) = some (a ++ '.' :: increment b) := by
      have release := releaseTokens_dotted (more := [b, c]) three
      simp only [dotted] at release
      simp [bump, release, join, List.intercalate, List.intersperse, Token.text]
    have positive : natOf n ≠ 0 := by omega
    have ceiling : ∀ x, compareVersions x (a ++ '.' :: increment b) =
        compareVersions x (a ++ '.' :: n) := by
      intro x
      rw [compareVersions, compareVersions,
        segments_two ha (increment_spec hb).2 (by rw [number hb next]; exact positive),
        segments_two ha hn positive]
      exact padCmp_last (same_value (number hb next)) [.num a] _
    have := satisfies_arrow (v := v) (operand_dotted (more := [b, c]) three) bumped
      ceiling
    simpa only [dotted, arrow, List.append_assoc, List.cons_append] using this

end Deps.Proofs
