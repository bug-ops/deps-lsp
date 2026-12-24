import Deps.Model.Tag
import Deps.Spec.Order

/-!
# Git tag statements (VORD-001)
-/

namespace Deps.Spec

open Deps.Model

/-- VORD-001: `TagOrder` is a total preorder on versions. -/
def tagTotalPreorder : Prop :=
  IsTotalPreorder Tag.cmpVersion

end Deps.Spec
