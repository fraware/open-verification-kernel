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


/-!
## A bounded concrete authorization-command semantics

Source.Stmt is a formal representation of a deliberately restricted Python
handler shape. It has distinct operational rules for completed, denied, and
effect-producing executions. The translation to the previously verified
Command calculus is explicit, and the following simulation theorem is proved.

Trust boundary: an actual Python/FastAPI AST must first be recognized and
translated into Source.Stmt, with authenticated inputs, trustworthy integer
equality, primitive exceptions, and the configured sink meaning preserved.
The Python frontend is currently tested, not proved equivalent to CPython.
-/

namespace BoundedAuthorizationTrace.Source

/-- External environment: requested and authenticated resource identities. -/
structure Context where
  requested : Nat
  authenticated : Nat
  deriving Repr, DecidableEq

/-- Finite source-statement language for a restricted FastAPI handler body. -/
inductive Stmt where
  | noop
  | checkTenant
  | protectedWrite
  | seq (first second : Stmt)
  | branch (left right : Stmt)
  deriving Repr, DecidableEq

/-- Termination status: a failed check exits before the following statement. -/
inductive Outcome where
  | returned
  | denied
  deriving Repr, DecidableEq

/-- The only externally relevant event in this restricted source semantics. -/
inductive Event where
  | protectedWrite
  deriving Repr, DecidableEq

/--
Concrete operational semantics. An equality check fails closed for a mismatched
tenant. Events produced before a later denial are preserved in the trace.

A branch nondeterministically covers both sides; a trusted Boolean condition
in the Python subset selects one of them, so this is an over-approximation.
-/
inductive Executes (ctx : Context) : Stmt → List Event → Outcome → Prop where
  | noop : Executes ctx .noop [] .returned
  | checkAllowed (eqTenant : ctx.requested = ctx.authenticated) :
      Executes ctx .checkTenant [] .returned
  | checkDenied (different : ctx.requested ≠ ctx.authenticated) :
      Executes ctx .checkTenant [] .denied
  | write : Executes ctx .protectedWrite [.protectedWrite] .returned
  | seqContinue {a b : Stmt} {t₁ t₂ : List Event} {outcome : Outcome} :
      Executes ctx a t₁ .returned →
      Executes ctx b t₂ outcome →
      Executes ctx (.seq a b) (t₁ ++ t₂) outcome
  | seqDenied {a b : Stmt} {t : List Event} :
      Executes ctx a t .denied →
      Executes ctx (.seq a b) t .denied
  | branchLeft {a b : Stmt} {t : List Event} {outcome : Outcome} :
      Executes ctx a t outcome →
      Executes ctx (.branch a b) t outcome
  | branchRight {a b : Stmt} {t : List Event} {outcome : Outcome} :
      Executes ctx b t outcome →
      Executes ctx (.branch a b) t outcome

/-- Explicit lowering of the restricted source syntax into the abstract model. -/
def lower : Stmt → BoundedAuthorizationTrace.Command
  | .noop => .skip
  | .checkTenant => .check
  | .protectedWrite => .effect
  | .seq a b => .seq (lower a) (lower b)
  | .branch a b => .choice (lower a) (lower b)

/--
Simulation of both continuation and trace emission. In particular, a source
effect that occurs before a later check denial is still represented by the
abstract model, and a source effect reached after a successful prefix is
represented by the model's continuation rule.
-/
theorem executes_refines
    {ctx : Context} {stmt : Stmt} {trace : List Event} {result : Outcome}
    (execution : Executes ctx stmt trace result)
    (unauthorized : ctx.requested ≠ ctx.authenticated) :
    (result = .returned →
      BoundedAuthorizationTrace.FinishesUnauthorized (lower stmt)) ∧
    (Event.protectedWrite ∈ trace →
      BoundedAuthorizationTrace.EmitsUnauthorized (lower stmt)) := by
  induction execution with
  | noop =>
      constructor
      · intro _
        exact .skip
      · intro impossible
        cases impossible
  | checkAllowed eqTenant =>
      exact False.elim (unauthorized eqTenant)
  | checkDenied _ =>
      constructor
      · intro impossible
        cases impossible
      · intro impossible
        cases impossible
  | write =>
      constructor
      · intro _
        exact .effect
      · intro _
        exact .direct
  | seqContinue first second ihFirst ihSecond =>
      constructor
      · intro returned
        exact .seq (ihFirst.1 rfl) (ihSecond.1 returned)
      · intro observed
        cases List.mem_append.mp observed with
        | inl fromFirst =>
            exact .seqLeft (ihFirst.2 fromFirst)
        | inr fromSecond =>
            exact .seqRight (ihFirst.1 rfl) (ihSecond.2 fromSecond)
  | seqDenied first ih =>
      constructor
      · intro impossible
        cases impossible
      · intro observed
        exact .seqLeft (ih.2 observed)
  | branchLeft run ih =>
      constructor
      · intro returned
        exact .left (ih.1 returned)
      · intro observed
        exact .chooseLeft (ih.2 observed)
  | branchRight run ih =>
      constructor
      · intro returned
        exact .right (ih.1 returned)
      · intro observed
        exact .chooseRight (ih.2 observed)

/--
Source-language safety theorem, restricted to executions and values described
by the operational semantics above. Does not assert CPython correspondence.
-/
theorem no_unauthorized_source_write
    {ctx : Context} {stmt : Stmt} {trace : List Event} {result : Outcome}
    (unauthorized : ctx.requested ≠ ctx.authenticated)
    (safeModel : (BoundedAuthorizationTrace.analyze (lower stmt)).mayEmit = false)
    (execution : Executes ctx stmt trace result) :
    Event.protectedWrite ∉ trace := by
  intro observed
  exact BoundedAuthorizationTrace.negative_result_sound safeModel
    ((executes_refines execution unauthorized).2 observed)

/-- Concrete checked example: authentication before write excludes unauthorized writes. -/
theorem checked_handler_safe
    {ctx : Context} {trace : List Event} {result : Outcome}
    (unauthorized : ctx.requested ≠ ctx.authenticated)
    (execution : Executes ctx (.seq .checkTenant .protectedWrite) trace result) :
    Event.protectedWrite ∉ trace := by
  exact no_unauthorized_source_write unauthorized (by decide) execution

/-- An effect before the check cannot be certified safe by the analyzer. -/
example :
    (BoundedAuthorizationTrace.analyze
      (lower (.seq .protectedWrite .checkTenant))).mayEmit = true := by decide

/-- If either branch can write before checking, the model rejects universal safety. -/
example :
    (BoundedAuthorizationTrace.analyze
      (lower (.branch (.seq .checkTenant .protectedWrite)
        .protectedWrite))).mayEmit = true := by decide

end BoundedAuthorizationTrace.Source
