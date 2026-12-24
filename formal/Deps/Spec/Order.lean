import Deps.Model.Order

/-!
# What an order must satisfy, and the documented shapes of requirement text
-/

namespace Deps.Spec

open Deps.Model

/-- A version as the range documentation writes one: letters, digits, `.` and `-`. -/
def isPlain (a : Str) : Bool :=
  !a.isEmpty && a.all fun c => c.isAlphanum || c == '.' || c == '-'

/-- `[a]`. -/
def pinText (a : Str) : Str :=
  '[' :: a ++ [']']

/-- `[a,)` or `(a,)`. -/
def minimumText (inclusive : Bool) (a : Str) : Str :=
  (if inclusive then '[' else '(') :: a ++ [',', ')']

/-- `(,b]` or `(,b)`. -/
def maximumText (inclusive : Bool) (b : Str) : Str :=
  '(' :: ',' :: b ++ [if inclusive then ']' else ')']

/-- `[a,b]`, `[a,b)`, `(a,b]` or `(a,b)`. -/
def betweenText (lowerIncl upperIncl : Bool) (a b : Str) : Str :=
  (if lowerIncl then '[' else '(') :: a ++ ',' :: b ++ [if upperIncl then ']' else ')']

/-- `x >= a` or `x > a`, under `cmp`. -/
def NotBelow (cmp : Str → Str → Ordering) (inclusive : Bool) (x a : Str) : Prop :=
  if inclusive then cmp x a ≠ .lt else cmp x a = .gt

/-- `x <= b` or `x < b`, under `cmp`. -/
def NotAbove (cmp : Str → Str → Ordering) (inclusive : Bool) (x b : Str) : Prop :=
  if inclusive then cmp x b ≠ .gt else cmp x b = .lt

/-- A total preorder presented as a three-way comparison. -/
structure IsTotalPreorder {α : Type} (cmp : α → α → Ordering) : Prop where
  /-- A value equals itself. -/
  refl : ∀ a, cmp a a = .eq
  /-- Swapping the arguments swaps the answer, so every pair is comparable. -/
  swap : ∀ a b, cmp a b = (cmp b a).swap
  /-- "Not above" is transitive. -/
  trans : ∀ a b c, cmp a b ≠ .gt → cmp b c ≠ .gt → cmp a c ≠ .gt

end Deps.Spec
