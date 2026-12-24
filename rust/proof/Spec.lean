module
prelude
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

/-- Crate-level safety and functional specification.
Replace `property` (and any `unsafe` caller preconditions in `safety`) with
the behavior your crate must satisfy. -/
def specs : Specs where
  safety := fun _ _ => True
  property := fun _ => True

end Spec

end
