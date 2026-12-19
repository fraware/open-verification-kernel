/-!
# Bounded unauthorized-effect trace semantics

This file formalizes a small abstract command language, not Python or FastAPI.
It proves soundness of a conservative Boolean effect detector against the
inductively defined executions in which authorization is absent.

The theorem about a real program below has an explicit, externally supplied
source-to-model refinement premise. No implementation here establishes that
premise for the Python AST extractor or the FastAPI runtime.

No sorry and no project axioms are used.
-/

namespace BoundedAuthorizationTrace

/-- Restricted commands; check aborts when authorization is absent. -/
inductive Command where
  | skip
  | check
  | effect
  | seq (first second : Command)
  | choice (left right : Command)
  deriving Repr, DecidableEq

/-- A conservative summary of execution with an unauthorized principal. -/
structure Summary where
  canFinish : Bool
  mayEmit : Bool
  deriving Repr, DecidableEq

/--
Compositional abstract interpreter. A prefix that executes an effect before a
subsequent abort still counts as emitting an effect.

A choice conservatively includes both possible branches.
-/
def analyze : Command → Summary
  | .skip => ⟨true, false⟩
  | .check => ⟨false, false⟩
  | .effect => ⟨true, true⟩
  | .seq first second =>
      let a := analyze first
      let b := analyze second
      ⟨a.canFinish && b.canFinish, a.mayEmit || (a.canFinish && b.mayEmit)⟩
  | .choice left right =>
      let a := analyze left
      let b := analyze right
      ⟨a.canFinish || b.canFinish, a.mayEmit || b.mayEmit⟩

/-- Successful termination of an unauthorized execution of the abstract code. -/
inductive FinishesUnauthorized : Command → Prop where
  | skip : FinishesUnauthorized .skip
  | effect : FinishesUnauthorized .effect
  | seq {a b : Command} :
      FinishesUnauthorized a → FinishesUnauthorized b →
      FinishesUnauthorized (.seq a b)
  | left {a b : Command} :
      FinishesUnauthorized a → FinishesUnauthorized (.choice a b)
  | right {a b : Command} :
      FinishesUnauthorized b → FinishesUnauthorized (.choice a b)

/--
An unauthorized effect occurred on any reachable prefix, including a prefix
of an execution later aborted by a check.
-/
inductive EmitsUnauthorized : Command → Prop where
  | direct : EmitsUnauthorized .effect
  | seqLeft {a b : Command} :
      EmitsUnauthorized a → EmitsUnauthorized (.seq a b)
  | seqRight {a b : Command} :
      FinishesUnauthorized a → EmitsUnauthorized b →
      EmitsUnauthorized (.seq a b)
  | chooseLeft {a b : Command} :
      EmitsUnauthorized a → EmitsUnauthorized (.choice a b)
  | chooseRight {a b : Command} :
      EmitsUnauthorized b → EmitsUnauthorized (.choice a b)

/-- A finishing execution is included in the continuation summary. -/
theorem finishes_sound {c : Command} (h : FinishesUnauthorized c) :
    (analyze c).canFinish = true := by
  induction h with
  | skip =>
      rfl
  | effect =>
      rfl
  | seq ha hb iha ihb =>
      simp [analyze, iha, ihb]
  | left ha ih =>
      simp [analyze, ih]
  | right hb ih =>
      simp [analyze, ih]

/-- Every reachable unauthorized effect is represented by the abstract summary. -/
theorem emits_sound {c : Command} (h : EmitsUnauthorized c) :
    (analyze c).mayEmit = true := by
  induction h with
  | direct =>
      rfl
  | seqLeft ha ih =>
      simp [analyze, ih]
  | seqRight hFinish hEmit ih =>
      have hPrefix := finishes_sound hFinish
      simp [analyze, hPrefix, ih]
  | chooseLeft ha ih =>
      simp [analyze, ih]
  | chooseRight ha ih =>
      simp [analyze, ih]

/--
A negative result rules out all unauthorized effects in the explicitly defined
abstract command semantics, including effects on aborted traces.
-/
theorem negative_result_sound {c : Command}
    (h : (analyze c).mayEmit = false) : ¬ EmitsUnauthorized c := by
  intro observed
  have detected := emits_sound observed
  simp [h] at detected

/--
The desired source-level inference is conditional on a separately proved
source-to-model correspondence premise. The premise is not established by this
file, a passing AST census, or an HMAC signature.
-/
theorem conditional_source_safety
    {Concrete : Type} (sourceEmits : Concrete → Prop)
    (extract : Concrete → Command)
    (refines : ∀ source : Concrete,
      sourceEmits source → EmitsUnauthorized (extract source))
    (source : Concrete)
    (accepted : (analyze (extract source)).mayEmit = false) :
    ¬ sourceEmits source := by
  intro sourceEffect
  exact negative_result_sound accepted (refines source sourceEffect)

-- Sanity controls: authorization before effect blocks unauthorized execution.
example : (analyze (.seq .check .effect)).mayEmit = false := by decide

-- Checking after a protected effect does not undo the prior effect.
example : (analyze (.seq .effect .check)).mayEmit = true := by decide

-- One unsafe branch prevents a negative result for the choice.
example : (analyze (.choice (.seq .check .effect) .effect)).mayEmit = true := by decide

end BoundedAuthorizationTrace
